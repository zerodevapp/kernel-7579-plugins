#!/usr/bin/env python3
"""Hand-assembled extreme-optimized EVM bytecode generator for Ethereum's finalized leanSPHINCS verifier
(`ethereum/lean-sphincs` commit `164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).

Generates `src/utils/LeanSphincsVerifierHandrolled.sol`, a single deployed contract
implementing BOTH:
  - `ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool`
  - `IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4`

Key EVM-level optimizations over upstream Solidity/Yul `LeanSphincs.sol` (81,967 gas warm):
  1. Native dual-selector dispatch with branchless `MEM_RET_OK` return: eliminates the +4,600 gas
     ERC-7913 wrapper hop & 5,646B calldata copy and early-exits on non-zero `P`/`m1` padding.
  2. 36 inlined computed-`JUMP` fallthrough WOTS+C chains inside `sub_wots`, padded to an exact
     16-byte stride using zero-extra-gas `PUSH2`/`PUSH3` immediates (`PUSH0` at `step == 0`):
     - Pre-shifts `digits >> 112` once for SWAR (`SWAR_MUL_9_SHL112` wraps upper terms mod 2^256)
       and extracts `16 * d_i` directly via `(d112 >> (136 - 4*i)) & 0xF0` (zero `BYTE`, zero `MUL`).
     - Zero return jumps, zero binary-tree branches, zero per-step loop overhead.
  3. All 16 FORS trees and all hypertree Merkle paths (`path5` ×2 + `path18`) fully inlined using
     immutable `idx0` on stack + pre-write `MSTORE(0x20, (lvl << 224) | (idx0 << (192 - lvl)))`
     before `MSTORE(0x28, left)` (spilled low bits overwritten immediately by `MSTORE(0x28)`),
     bit-mask parity `idx0 & (1 << (lvl - 1))`, and 9-gas compile-time constant ADRS at top levels.
  4. 100% stack-resident hypertree Layers 0..2 (`p_sig`, `tail`, `tree`, `lay`, `leaf` never spill
     to memory; max memory footprint 0x360).
"""

import os

OP = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "LT": 0x10, "GT": 0x11,
    "EQ": 0x14, "ISZERO": 0x15, "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19,
    "BYTE": 0x1A, "SHL": 0x1B, "SHR": 0x1C, "KECCAK256": 0x20,
    "CALLDATALOAD": 0x35, "CALLDATASIZE": 0x36, "CALLDATACOPY": 0x37,
    "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "MSTORE8": 0x53,
    "JUMP": 0x56, "JUMPI": 0x57, "JUMPDEST": 0x5B, "PUSH0": 0x5F,
    "RETURN": 0xF3, "REVERT": 0xFD,
}
for _i in range(1, 33):
    OP[f"PUSH{_i}"] = 0x5F + _i
for _i in range(1, 17):
    OP[f"DUP{_i}"] = 0x7F + _i
    OP[f"SWAP{_i}"] = 0x8F + _i


class Asm:
    """Two-pass EVM bytecode assembler with fixed-width 2-byte label references."""

    def __init__(self):
        self.items = []
        self.labels = {}

    def op(self, name):
        self.items.append(("op", OP[name]))

    def push(self, val):
        if val == 0:
            self.op("PUSH0")
            return
        assert val > 0
        n = (val.bit_length() + 7) // 8
        assert 1 <= n <= 32
        self.items.append(("op", OP[f"PUSH{n}"]))
        self.items.append(("raw", val.to_bytes(n, "big")))

    def push_exact(self, n: int, val: int):
        assert 1 <= n <= 32
        assert 0 <= val < (1 << (8 * n))
        self.items.append(("op", OP[f"PUSH{n}"]))
        self.items.append(("raw", val.to_bytes(n, "big")))

    def label(self, name):
        self.items.append(("label", name))

    def jumpdest(self, name):
        self.label(name)
        self.op("JUMPDEST")

    def push_label(self, name):
        self.items.append(("push_label", name))

    def jumpi(self, name):
        self.push_label(name)
        self.op("JUMPI")

    def jump(self, name):
        self.push_label(name)
        self.op("JUMP")

    def assemble(self):
        pc = 0
        self.labels = {}
        for kind, val in self.items:
            if kind == "label":
                assert val not in self.labels, f"duplicate label {val}"
                self.labels[val] = pc
            elif kind == "op":
                pc += 1
            elif kind == "raw":
                pc += len(val)
            elif kind == "push_label":
                pc += 3
        assert pc <= 0xFFFF, f"code too large for PUSH2: {pc}"

        out = bytearray()
        for kind, val in self.items:
            if kind == "label":
                continue
            elif kind == "op":
                out.append(val)
            elif kind == "raw":
                out.extend(val)
            elif kind == "push_label":
                target = self.labels[val]
                out.append(OP["PUSH2"])
                out.extend(target.to_bytes(2, "big"))
        return bytes(out)


# Scratch memory slots (above 0x31d end of WOTS pk buffer)
MEM_ROOT = 0x320
MEM_RET_OK = 0x340

MASK18 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF0000000000000000000000000000
SEL_LEAN_SPHINCS = 0xF2FD7E98  # verify(bytes32,bytes32,bytes32,bytes32,bytes)
SEL_ERC7913 = 0x024AD318       # verify(bytes,bytes32,bytes)
ERC7913_OK = 0x024AD318 << 224
ERC7913_FAIL = 0xFFFFFFFF << 224

CONTEXT_WORD_36 = 0x286C65616E535048494E43533A6E31383A68352E352E31383A6B3136613130
CONTEXT_WORD_40 = 0x4E43533A6E31383A68352E352E31383A6B313661313077313676333654333430

SWAR_MASK_NIB = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
SWAR_MASK_BYTE = 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF
# Pre-shifted by 112 bits so the 9-lane sum lands in bits 240..255 and upper convolution terms wrap mod 2^256!
SWAR_MUL_9_SHL112 = 0x000100010001000100010001000100010001 << 112


def emit_merkle_levels(a: Asm, prefix: str, p_dup: str, height: int, base_off: int, const_top_idx: int = 0):
    """Emit `height` inlined Merkle levels using immutable `idx0` on stack and pre-write `MSTORE(0x20)`.
    Trick: `(lvl << 224) | (idx0 << (192 - lvl))` places exact `(lvl, idx0 >> lvl)` into bytes `0x20..0x27`,
    and the low `lvl` bits spilling into `0x28..0x2A` are immediately overwritten by `MSTORE(0x28, left)`.
    Parity check uses `idx0 & (1 << (lvl - 1))` directly (no SHR, no mutating idx, no base word on stack).
    At the final level `height`, `idx0 >> height` is compile-time constant `const_top_idx`, so ADRS is a
    single 9-gas `PUSH; PUSH 0x20; MSTORE`.

    Entry stack: [..., p, ..., idx0, h0]  (where `p` is at `p_dup` when stack is `[..., idx0, h]`)
    Exit  stack: [..., h_root]            (`idx0` is consumed and popped at final level)
    """
    for lvl in range(1, height + 1):
        sib_off = base_off + 18 * (lvl - 1)
        is_last = (lvl == height)

        # 1. Write bytes 0x20..0x27 = (lvl << 224) | ((idx0 >> lvl) << 192) BEFORE MSTORE(0x28)
        if is_last:
            a.push((lvl << 224) | (const_top_idx << 192))
            a.push(0x20)
            a.op("MSTORE")
        else:
            a.op("DUP2")  # idx0
            a.push(192 - lvl)
            a.op("SHL")
            a.push(lvl << 224)
            a.op("OR")
            a.push(0x20)
            a.op("MSTORE")

        # 2. Load sibling, branch on bit (lvl - 1) of idx0, store (left, right) at (0x28, 0x3A)
        a.op(p_dup)  # p
        if sib_off != 0:
            a.push(sib_off)
            a.op("ADD")
        a.op("CALLDATALOAD")  # [..., idx0, h, sib]
        a.op("DUP3")          # idx0
        a.push(1 << (lvl - 1))
        a.op("AND")
        lbl_ns = f"{prefix}_ns_{lvl}"
        a.jumpi(lbl_ns)
        a.op("SWAP1")
        a.jumpdest(lbl_ns)
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.op("MSTORE")        # [..., idx0]
        if is_last:
            a.op("POP")       # pop idx0
        a.push(0x4C)
        a.push(0)
        a.op("KECCAK256")     # [..., (idx0,) h_next]


def emit_inlined_fors_tree(a: Asm, tree_idx: int):
    """Fully inlined FORS tree `tree_idx` (0..15).
    Precondition: memory[0x08..0x1F] already holds `tail || layer=0 || tree || type=3 || leaf`.
    Entry stack: [..., p, d0]  (d0 on top for zero-cost consume on tree 15!)
    Exit  stack: [..., p, d0]  (for tree_idx < 15), or [..., p] (for tree_idx == 15)
    """
    p_base = 18 + 198 * tree_idx
    shift_amt = 246 - 10 * tree_idx
    is_last_tree = (tree_idx == 15)

    # 1. Extract t0 = (tree_idx << 10) | ((d0 >> shift_amt) & 0x3FF)
    if not is_last_tree:
        a.op("DUP1")  # d0
    a.push(shift_amt)
    a.op("SHR")
    if tree_idx != 0:
        a.push(0x3FF)
        a.op("AND")
        a.push(tree_idx << 10)
        a.op("OR")
    # Stack: [..., p, (d0,) t0]
    p_dup_l0 = "DUP2" if is_last_tree else "DUP3"
    p_dup_levels = "DUP3" if is_last_tree else "DUP4"

    # 2. Level 0 leaf hash: write 0x20..0x27 = (0 << 224) | (t0 << 192) BEFORE MSTORE(0x28, sk)
    a.op("DUP1")
    a.push(192)
    a.op("SHL")
    a.push(0x20)
    a.op("MSTORE")
    a.op(p_dup_l0)  # p
    a.push(p_base)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(0x28)
    a.op("MSTORE")
    a.push(0x3A)
    a.push(0)
    a.op("KECCAK256")
    # Stack: [..., p, (d0,) t0, h0]

    # 3. Levels 1..10 (with compile-time constant top index = tree_idx at level 10)
    emit_merkle_levels(a, f"f{tree_idx}", p_dup_levels, 10, p_base + 18, const_top_idx=tree_idx)
    # Stack: [..., p, (d0,) h_root]
    a.push(0x88 + 18 * tree_idx)
    a.op("MSTORE")


def build_runtime() -> bytes:
    a = Asm()

    # =========================================================================
    # 0. Dual-selector dispatch (`ILeanSphincs.verify` & `IERC7913SignatureVerifier.verify`)
    # =========================================================================
    a.push(0)
    a.op("CALLDATALOAD")
    a.push(224)
    a.op("SHR")
    a.op("DUP1")
    a.push(SEL_LEAN_SPHINCS)
    a.op("EQ")
    a.jumpi("entry_lean_sphincs")

    a.push(SEL_ERC7913)
    a.op("EQ")
    a.jumpi("entry_erc7913")

    a.push(0)
    a.push(0)
    a.op("REVERT")

    # -------------------------------------------------------------------------
    # Entry A: ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes sig)
    # -------------------------------------------------------------------------
    a.jumpdest("entry_lean_sphincs")
    a.op("POP")
    a.push(164)
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    # Store success return value (`1`) once for branchless final return
    a.push(1)
    a.push(MEM_RET_OK)
    a.op("MSTORE")

    a.push(0x84)
    a.op("CALLDATALOAD")
    a.push(1 << 32)
    a.op("DUP2")
    a.op("GT")
    a.jumpi("bad_calldata")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(32)
    a.op("ADD")
    a.op("DUP1")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    a.op("SWAP1")
    a.op("CALLDATALOAD")
    a.push(5646)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.op("DUP1")
    a.push(5646)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    # Stack: [p_sig]

    a.push(0x04)
    a.op("CALLDATALOAD")  # [p_sig, P]
    a.op("DUP1")
    a.push(144)
    a.op("SHL")
    a.push(0x64)
    a.op("CALLDATALOAD")  # m1
    a.op("DUP1")
    a.push(32)
    a.op("SHL")
    a.op("SWAP1")
    a.op("SWAP2")
    a.op("OR")
    # Early fail if non-zero padding in low 14B of P or low 28B of m1!
    a.jumpi("ret_fail")
    a.push(0x80)
    a.op("MSTORE")
    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0x24)
    a.op("CALLDATALOAD")  # [p_sig, P, root]
    a.jump("core_verify")

    # -------------------------------------------------------------------------
    # Entry B: IERC7913SignatureVerifier.verify(bytes key, bytes32 hash, bytes sig)
    # -------------------------------------------------------------------------
    a.jumpdest("entry_erc7913")
    a.push(100)
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    a.push(ERC7913_OK)
    a.push(MEM_RET_OK)
    a.op("MSTORE")

    a.push(0x04)
    a.op("CALLDATALOAD")
    a.push(1 << 32)
    a.op("DUP2")
    a.op("GT")
    a.jumpi("bad_calldata")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(32)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(36)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.push(32)
    a.op("ADD")
    a.op("DUP1")
    a.push(36)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    # Stack: [p_key]

    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(1 << 32)
    a.op("DUP2")
    a.op("GT")
    a.jumpi("bad_calldata")
    a.push(4)
    a.op("ADD")
    a.op("DUP1")
    a.push(32)
    a.op("ADD")
    a.op("DUP1")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    a.op("SWAP1")
    a.op("CALLDATALOAD")
    a.push(5646)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.op("DUP1")
    a.push(5646)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    # Stack: [p_key, p_sig]

    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    # Note: 0x80 and MEM_PAD_BAD are already 0 (fresh EVM memory)!

    a.op("SWAP1")          # [p_sig, p_key]
    # Note: P does not need MASK18 — every use of P overwrites bytes >= 18 or shifts them out via SHR(112)!
    a.op("DUP1")
    a.op("CALLDATALOAD")   # [p_sig, p_key, P_raw]
    a.op("SWAP1")
    a.push(18)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK18)
    a.op("AND")            # [p_sig, P_raw, root]

    # =========================================================================
    # 1. Core Verification: Digest + Setup (Stack: [p_sig, P, root])
    # =========================================================================
    a.jumpdest("core_verify")
    a.op("DUP1")
    a.push(MEM_ROOT)
    a.op("MSTORE")
    a.op("DUP3")           # p_sig
    a.op("CALLDATALOAD")   # R
    a.push(0)
    a.op("MSTORE")
    a.op("DUP2")           # P
    a.push(0x12)
    a.op("MSTORE")
    a.push(0x24)
    a.op("MSTORE")         # [p_sig, P]
    a.push(CONTEXT_WORD_36)
    a.push(0x36)
    a.op("MSTORE")
    a.push(CONTEXT_WORD_40)
    a.push(0x40)
    a.op("MSTORE")
    a.push(0x84)
    a.push(0)
    a.op("KECCAK256")      # [p_sig, P, d0]

    a.op("SWAP1")          # [p_sig, d0, P]
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP1")
    a.push(0x60)
    a.op("MSTORE")
    a.push(112)
    a.op("SHR")
    a.push(176)
    a.op("SHL")            # [p_sig, d0, tail]
    a.op("SWAP2")          # [tail, d0, p_sig]
    a.op("SWAP1")          # [tail, p_sig, d0]

    a.op("DUP1")
    a.push(72)
    a.op("SHR")
    a.push(0x7FFFFF)
    a.op("AND")            # [tail, p_sig, d0, tree]
    a.op("SWAP2")          # [tail, tree, d0, p_sig]
    a.op("SWAP1")          # [tail, tree, p_sig, d0]

    a.op("DUP4")           # tail
    a.op("DUP4")           # tree
    a.push(104)
    a.op("SHL")
    a.op("OR")             # [tail, tree, p_sig, d0, lay0]
    a.op("SWAP2")          # [tail, tree, lay0, d0, p_sig]
    a.op("SWAP1")          # [tail, tree, lay0, p_sig, d0]

    a.op("DUP1")           # d0
    a.push(64)
    a.op("SHR")
    a.push(0x1F)
    a.op("AND")            # [tail, tree, lay0, p_sig, d0, leaf0]
    a.op("DUP4")           # lay0
    a.op("DUP2")           # leaf0
    a.push(64)
    a.op("SHL")
    a.op("OR")             # [tail, tree, lay0, p_sig, d0, leaf0, lay0Leaf]

    a.op("DUP1")
    a.push(4 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")

    # Seed memory[0x08..0x1F] ONCE with fors_base (`type=3`); never overwritten across all 16 FORS trees!
    a.push(3 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")         # [tail, tree, lay0, p_sig, d0, leaf0]
    a.op("SWAP2")          # [tail, tree, lay0, leaf0, d0, p_sig]
    a.op("SWAP1")          # [tail, tree, lay0, leaf0, p_sig, d0]

    # =========================================================================
    # 2. All 16 FORS Trees Fully Inlined (Stack: [..., p_sig, d0] -> [..., p_sig])
    # =========================================================================
    for tree_idx in range(16):
        emit_inlined_fors_tree(a, tree_idx)

    # FORS public key (bottom message M0)
    a.push(328)
    a.push(0x60)
    a.op("KECCAK256")      # [tail, tree, lay0, leaf0, p_sig, M0]

    # =========================================================================
    # 3. Hypertree Layers 0, 1, 2 (100% register/stack-resident — zero memory spills!)
    # =========================================================================
    # --- Layer 0 WOTS: [tail, tree, lay0, leaf0, p_sig, M0] ---
    a.push_label("wots_ret_0")
    a.op("SWAP1")          # [tail, tree, lay0, leaf0, p_sig, ret_pc, M0]
    a.op("DUP3")           # p_sig
    a.push(3186)
    a.op("ADD")
    a.op("SWAP1")          # [tail, tree, lay0, leaf0, p_sig, ret_pc, p, M0]
    a.op("DUP6")           # lay0
    a.op("DUP6")           # leaf0
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")          # [tail, tree, lay0, leaf0, p_sig, ret_pc, p, base, M0]
    a.jump("sub_wots")
    a.jumpdest("wots_ret_0")
    # Stack: [tail, tree, lay0, leaf0, p_sig, pk0]

    # --- Layer 0 Path5 (inlined): consumes lay0 & leaf0 -> [tail, tree, p_sig, M1] ---
    a.op("SWAP3")          # [tail, tree, pk0, leaf0, p_sig, lay0]
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")         # [tail, tree, pk0, leaf0, p_sig]
    a.op("SWAP2")          # [tail, tree, p_sig, leaf0, pk0]
    a.op("DUP3")           # p_sig
    a.push(3838)
    a.op("ADD")            # [tail, tree, p_sig, leaf0, pk0, p]
    a.op("SWAP2")          # [tail, tree, p_sig, p, pk0, leaf0]
    a.op("SWAP1")          # [tail, tree, p_sig, p, leaf0, pk0]
    emit_merkle_levels(a, "p5_0", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")            # [tail, tree, p_sig, M1]

    # --- Layer 1 setup: [tail, tree, p_sig, M1] -> [tail, tree1, p_sig, leaf1, lay1, M1] ---
    a.op("SWAP2")          # [tail, M1, p_sig, tree]
    a.op("DUP1")
    a.push(0x1F)
    a.op("AND")            # [tail, M1, p_sig, tree, leaf1]
    a.op("SWAP1")
    a.push(5)
    a.op("SHR")            # [tail, M1, p_sig, leaf1, tree1]
    a.op("DUP1")
    a.push(104)
    a.op("SHL")
    a.op("DUP6")           # tail
    a.push(1 << 168)
    a.op("OR")
    a.op("OR")             # [tail, M1, p_sig, leaf1, tree1, lay1]
    a.op("SWAP1")          # [tail, M1, p_sig, leaf1, lay1, tree1]
    a.op("SWAP4")          # [tail, tree1, p_sig, leaf1, lay1, M1]

    # --- Layer 1 WOTS ---
    a.push_label("wots_ret_1")
    a.op("SWAP1")          # [tail, tree1, p_sig, leaf1, lay1, ret_pc, M1]
    a.op("DUP5")           # p_sig
    a.push(3928)
    a.op("ADD")
    a.op("SWAP1")          # [tail, tree1, p_sig, leaf1, lay1, ret_pc, p, M1]
    a.op("DUP4")           # lay1
    a.op("DUP6")           # leaf1
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")          # [tail, tree1, p_sig, leaf1, lay1, ret_pc, p, base, M1]
    a.jump("sub_wots")
    a.jumpdest("wots_ret_1")
    # Stack: [tail, tree1, p_sig, leaf1, lay1, pk1]

    # --- Layer 1 Path5 (inlined): consumes lay1 & leaf1 -> [tail, tree1, p_sig, M2] ---
    a.op("SWAP1")          # [tail, tree1, p_sig, leaf1, pk1, lay1]
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")         # [tail, tree1, p_sig, leaf1, pk1]
    a.op("DUP3")           # p_sig
    a.push(4580)
    a.op("ADD")            # [tail, tree1, p_sig, leaf1, pk1, p]
    a.op("SWAP2")          # [tail, tree1, p_sig, p, pk1, leaf1]
    a.op("SWAP1")          # [tail, tree1, p_sig, p, leaf1, pk1]
    emit_merkle_levels(a, "p5_1", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")            # [tail, tree1, p_sig, M2]

    # --- Layer 2 setup: consumes tail & tree1 -> [p_sig, lay2, leaf2, M2] ---
    a.op("SWAP3")          # [M2, tree1, p_sig, tail]
    a.push(2 << 168)
    a.op("OR")             # [M2, tree1, p_sig, tail_l2]
    a.op("DUP3")           # tree1
    a.push(18)
    a.op("SHR")
    a.push(104)
    a.op("SHL")
    a.op("OR")             # [M2, tree1, p_sig, lay2]
    a.op("SWAP2")          # [M2, lay2, p_sig, tree1]
    a.push(0x3FFFF)
    a.op("AND")            # [M2, lay2, p_sig, leaf2]
    a.op("SWAP1")          # [M2, lay2, leaf2, p_sig]
    a.op("SWAP3")          # [p_sig, lay2, leaf2, M2]

    # --- Layer 2 WOTS ---
    a.push_label("wots_ret_2")
    a.op("SWAP1")          # [p_sig, lay2, leaf2, ret_pc, M2]
    a.op("DUP5")           # p_sig
    a.push(4670)
    a.op("ADD")
    a.op("SWAP1")          # [p_sig, lay2, leaf2, ret_pc, p, M2]
    a.op("DUP5")           # lay2
    a.op("DUP5")           # leaf2
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")          # [p_sig, lay2, leaf2, ret_pc, p, base, M2]
    a.jump("sub_wots")
    a.jumpdest("wots_ret_2")
    # Stack: [p_sig, lay2, leaf2, pk2]

    # --- Layer 2 Path18 (inlined): consumes p_sig, lay2, leaf2 -> [h_root] ---
    a.op("SWAP2")          # [p_sig, pk2, leaf2, lay2]
    a.push(2 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")         # [p_sig, pk2, leaf2]
    a.op("SWAP1")          # [p_sig, leaf2, pk2]
    a.op("SWAP2")          # [pk2, leaf2, p_sig]
    a.push(5322)
    a.op("ADD")            # [pk2, leaf2, p]
    a.op("SWAP2")          # [p, leaf2, pk2]
    emit_merkle_levels(a, "p18", "DUP3", 18, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")            # [h_root]

    # =========================================================================
    # 4. Final Check & Branchless Dual-Mode Return
    # =========================================================================
    a.push(MASK18)
    a.op("AND")
    a.push(MEM_ROOT)
    a.op("MLOAD")
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.push(MEM_RET_OK)
    a.op("MLOAD")
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_fail")
    # MEM_RET_OK is `1` for ILeanSphincs (`>> 224 == 0`) and `ERC7913_OK` for ERC-7913 (`>> 224 != 0`)!
    a.push(MEM_RET_OK)
    a.op("MLOAD")
    a.push(224)
    a.op("SHR")
    a.jumpi("ret_fail_7913")
    a.push(0)
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_fail_7913")
    a.push(ERC7913_FAIL)
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("bad_calldata")
    a.push(0)
    a.push(0)
    a.op("REVERT")

    # =========================================================================
    # Subroutine: sub_wots (36 inlined 16-byte-stride chains with direct SHR/AND!)
    # =========================================================================
    a.jumpdest("sub_wots")
    # Stack: [..., ret_pc, p, base, M]
    a.op("DUP2")
    a.push(7 << 96)
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.push(0x28)
    a.op("MSTORE")
    a.op("DUP2")
    a.op("CALLDATALOAD")
    a.push(0x3A)
    a.op("MSTORE")
    a.push(0x3E)
    a.push(0)
    a.op("KECCAK256")  # [..., ret_pc, p, base, digits]

    a.op("SWAP1")
    a.op("DUP1")
    a.push(1 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")
    a.push(0x08)
    a.op("MSTORE")     # [..., ret_pc, p, digits] (note: byte 0x23 is 0!)

    # Shift digits >> 112 ONCE into d112 (144 bits = 36 nibbles) and run SWAR digit-sum == 340 check
    a.push(112)
    a.op("SHR")        # [..., ret_pc, p, d112]
    a.op("DUP1")
    a.op("DUP1")
    a.push(SWAR_MASK_NIB)
    a.op("AND")
    a.op("SWAP1")
    a.push(4)
    a.op("SHR")
    a.push(SWAR_MASK_NIB)
    a.op("AND")
    a.op("ADD")
    a.op("DUP1")
    a.push(SWAR_MASK_BYTE)
    a.op("AND")
    a.op("SWAP1")
    a.push(8)
    a.op("SHR")
    a.push(SWAR_MASK_BYTE)
    a.op("AND")
    a.op("ADD")
    a.push(SWAR_MUL_9_SHL112)
    a.op("MUL")
    a.push(240)
    a.op("SHR")
    a.push(340)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # 36 inlined computed-JUMP fallthrough WOTS+C chains with EXACT 16-byte stride!
    # step == 0 uses PUSH0 (2 gas) + PUSH3 0x000027 (3 gas) to save 1 gas while keeping exact 16B stride.
    def emit_inlined_chain_body_16(chain_idx: int):
        for step in range(15):
            a.jumpdest(f"c{chain_idx}_s{step}")  # 1B
            if step == 0:
                a.op("PUSH0")                    # 1B (2 gas)
                a.push_exact(3, 0x27)            # 4B (3 gas)
            else:
                a.push_exact(1, step)            # 2B (3 gas)
                a.push_exact(2, 0x27)            # 3B (3 gas)
            a.op("MSTORE8")                      # 1B (3 gas)
            a.push_exact(2, 0x28)                # 3B (3 gas)
            a.op("MSTORE")                       # 1B (3 gas)
            a.push_exact(2, 0x3A)                # 3B (3 gas)
            a.op("PUSH0")                        # 1B (2 gas)
            a.op("KECCAK256")                    # 1B (42 gas) -> 16B exact!
        a.jumpdest(f"c{chain_idx}_s15")
        a.push(0x88 + 18 * chain_idx)
        a.op("MSTORE")

    # Direct nibble extraction from d112 (no BYTE(k), no odd-chain SHL on chains 0..34!):
    # Nibble i (0..35) sits at bits (140 - 4*i)..(143 - 4*i) of d112.
    # Shifting right by (136 - 4*i) and masking with 0xF0 directly yields `16 * d_i`!
    # Chain 34 needs NO shift (`d112 & 0xF0`), and Chain 35 consumes `d112` via `(d112 << 4) & 0xF0`.
    for i in range(36):
        # Stack: [..., ret_pc, p, d112]
        if i != 0:  # byte 0x23 is already 0 for chain 0!
            a.push(i)
            a.push(0x23)
            a.op("MSTORE8")
        a.op("DUP2")          # p
        a.push(4 + 18 * i)
        a.op("ADD")
        a.op("CALLDATALOAD")  # [..., ret_pc, p, d112, v]
        if i < 34:
            a.op("DUP2")      # d112
            a.push(136 - 4 * i)
            a.op("SHR")
            a.push(0xF0)
            a.op("AND")
        elif i == 34:
            a.op("DUP2")      # d112 (nibble 34 is already at bits 4..7!)
            a.push(0xF0)
            a.op("AND")
        else:
            a.op("SWAP1")     # [..., ret_pc, p, v, d112] (consumes d112!)
            a.push(4)
            a.op("SHL")
            a.push(0xF0)
            a.op("AND")
        a.push_label(f"c{i}_s0")
        a.op("ADD")
        a.op("JUMP")
        emit_inlined_chain_body_16(i)

    # Stack: [..., ret_pc, p] -> pop p, return keccak256(0x60, 688)
    a.op("POP")
    a.push(688)
    a.push(0x60)
    a.op("KECCAK256")
    a.op("SWAP1")
    a.op("JUMP")

    bytecode = a.assemble()
    # Verify exact 16-byte stride across all 36 inlined chain tables!
    for ci in range(36):
        b0 = a.labels[f"c{ci}_s0"]
        for s in range(16):
            assert a.labels[f"c{ci}_s{s}"] == b0 + 16 * s, f"stride mismatch c{ci}_s{s}"
    return bytecode


def emit_solidity(runtime: bytes) -> str:
    n = len(runtime)
    assert n <= 24576, f"exceeds EIP-170: {n} > 24576"
    hex_str = runtime.hex()
    return f"""// SPDX-License-Identifier: MIT
// Auto-generated by scripts/generate_lean_sphincs_handrolled.py — do not edit manually.
// Target spec: ethereum/lean-sphincs commit 164608f (leanSPHINCS:n18:h5.5.18:k16a10w16v36T340).
// Runtime bytecode size: {n} bytes (EIP-170 limit: 24,576 bytes).
// Natively implements BOTH:
//   - ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool
//   - IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4
pragma solidity ^0.8.24;

contract LeanSphincsVerifierHandrolled {{
    constructor() {{
        bytes memory runtime = hex"{hex_str}";
        assembly ("memory-safe") {{
            return(add(runtime, 32), mload(runtime))
        }}
    }}
}}
"""


if __name__ == "__main__":
    rt = build_runtime()
    print(f"Assembled LeanSphincsVerifierHandrolled runtime: {len(rt)} bytes (under EIP-170 by {24576 - len(rt)} B)")
    out_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "src",
        "utils",
        "LeanSphincsVerifierHandrolled.sol",
    )
    with open(out_path, "w") as f:
        f.write(emit_solidity(rt))
    print(f"Wrote {out_path}")
