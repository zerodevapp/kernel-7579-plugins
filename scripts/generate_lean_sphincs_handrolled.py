#!/usr/bin/env python3
"""Hand-assembled extreme-optimized EVM bytecode generator for Ethereum's finalized leanSPHINCS verifier
(`ethereum/lean-sphincs` commit `b8baf1b`: `leanSPHINCS:160-v1`, `n=20`, `h=20+5+5`, `FORS 17x10`, `WOTS+C v=40,w=16,T=375`).

Generates `src/utils/LeanSphincsVerifierHandrolled.sol`, a single `< 24,576 B` (EIP-170) contract
implementing BOTH:
  - `ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool`
  - `IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4`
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


# Scratch memory slots (safely above 0x60 + 842 + 12 = 0x3b6 end of WOTS pk buffer)
MEM_ROOT = 0x3C0
MEM_RET_OK = 0x3E0

MASK20 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000000
SEL_LEAN_SPHINCS = 0xF2FD7E98  # verify(bytes32,bytes32,bytes32,bytes32,bytes)
SEL_ERC7913 = 0x024AD318       # verify(bytes,bytes32,bytes)
ERC7913_OK = 0x024AD318 << 224
ERC7913_FAIL = 0xFFFFFFFF << 224

# 0x00 || 0x12 || "leanSPHINCS:160-v1" (20 bytes) stored at 0x3c (31-byte value -> leading 0x00 at 0x3c)
CONTEXT_WORD_3C = 0x126C65616E535048494E43533A3136302D7631000000000000000000000000

SWAR_MASK_NIB = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
SWAR_MASK_BYTE = 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF
# Pre-shifted by 96 bits so the 10-lane sum lands in bits 240..255!
SWAR_MUL_10_SHL96 = 0x0001000100010001000100010001000100010001 << 96


def emit_merkle_levels(a: Asm, prefix: str, p_dup: str, height: int, base_off: int, const_top_idx: int | None = 0):
    """Emit `height` inlined Merkle levels (n=20: ADRS height/idx at 0x22, left at 0x2a, right at 0x3e, len 0x52).
    Entry stack: [..., p, ..., idx0, h0]
    Exit  stack: [..., h_root]
    """
    for lvl in range(1, height + 1):
        sib_off = base_off + 20 * (lvl - 1)
        is_last = (lvl == height)

        if is_last and const_top_idx is not None:
            a.push((lvl << 224) | (const_top_idx << 192))
            a.push(0x22)
            a.op("MSTORE")
        else:
            a.op("DUP2")  # idx0
            a.push(192 - lvl)
            a.op("SHL")
            a.push(lvl << 224)
            a.op("OR")
            a.push(0x22)
            a.op("MSTORE")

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
        a.push(0x2A)
        a.op("MSTORE")
        a.push(0x3E)
        a.op("MSTORE")
        if is_last:
            a.op("POP")       # pop idx0
        a.push(0x52)
        a.push(0)
        a.op("KECCAK256")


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
    a.push(6772)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.op("DUP1")
    a.push(6772)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    # Stack: [p_sig]

    a.push(0x04)
    a.op("CALLDATALOAD")  # [p_sig, P]
    a.op("DUP1")
    a.push(160)
    a.op("SHL")
    a.push(0x64)
    a.op("CALLDATALOAD")  # m1
    a.op("DUP1")
    a.push(64)
    a.op("SHL")
    a.op("SWAP1")
    a.op("SWAP2")
    a.op("OR")
    # Early fail if non-zero padding in low 12B of P or low 24B of m1!
    a.jumpi("ret_fail")
    a.push(0x70)
    a.op("MSTORE")
    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(0x3A0)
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
    a.push(40)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.push(32)
    a.op("ADD")
    a.op("DUP1")
    a.push(40)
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
    a.push(6772)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")
    a.op("DUP1")
    a.push(6772)
    a.op("ADD")
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")
    # Stack: [p_key, p_sig]

    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x3A0)
    a.op("MSTORE")
    # 0x70 is already 0 in fresh EVM memory!

    a.op("SWAP1")          # [p_sig, p_key]
    a.op("DUP1")
    a.op("CALLDATALOAD")   # [p_sig, p_key, P_raw]
    a.op("SWAP1")
    a.push(20)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK20)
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
    a.push(0x14)
    a.op("MSTORE")
    a.push(0x28)
    a.op("MSTORE")         # [p_sig, P]
    a.push(CONTEXT_WORD_3C)
    a.push(0x3C)
    a.op("MSTORE")
    a.push(0x3A0)
    a.op("MLOAD")
    a.push(0x50)
    a.op("MSTORE")
    a.push(0x78)
    a.push(0)
    a.op("KECCAK256")      # [p_sig, P, d0]

    a.op("SWAP1")          # [p_sig, d0, P]
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP1")
    a.push(0x60)
    a.op("MSTORE")
    a.push(96)
    a.op("SHR")
    a.push(176)
    a.op("SHL")            # [p_sig, d0, tail]
    a.op("SWAP2")          # [tail, d0, p_sig]
    a.op("SWAP1")          # [tail, p_sig, d0]

    a.op("DUP1")
    a.push(48)
    a.op("SHR")
    a.push(0x1FFFFFF)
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
    a.push(40)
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
    a.push(0x6A)
    a.op("MSTORE")

    a.push(3 << 96)
    a.op("OR")
    a.push(0x0A)
    a.op("MSTORE")         # [tail, tree, lay0, p_sig, d0, leaf0]
    a.op("SWAP2")          # [tail, tree, lay0, leaf0, d0, p_sig]
    a.op("SWAP1")          # [tail, tree, lay0, leaf0, p_sig, d0]

    # =========================================================================
    # 2. FORS: 17 trees x height 10
    #    8-tree unrolled loop (2 iterations: trees 0..7 and 8..15) + tree 16 inlined!
    #    Stack on entry: [tail, tree, lay0, leaf0, p_sig, d0]
    #    Loop stack: [..., p_sig, p_cur, out_off, tree_base, d0_cur]
    # =========================================================================
    a.op("DUP2")           # p_sig
    a.push(20)
    a.op("ADD")            # p_cur = p_sig + 20
    a.push(0x8A)           # out_off
    a.push(0)              # tree_base
    # Stack: [..., p_sig, d0, p_cur, out_off, tree_base]
    a.op("SWAP3")          # [..., p_sig, tree_base, p_cur, out_off, d0]
    a.op("SWAP2")          # [..., p_sig, tree_base, d0, out_off, p_cur]
    a.op("SWAP3")          # [..., p_sig, p_cur, d0, out_off, tree_base]
    a.op("SWAP2")          # [..., p_sig, p_cur, tree_base, out_off, d0]
    # Let's keep clean order: [..., p_sig, p_cur, out_off, tree_base, d0_cur]
    a.op("SWAP1")
    a.op("SWAP2")
    a.op("SWAP1")          # [..., p_sig, p_cur, out_off, tree_base, d0_cur]

    a.jumpdest("fors_loop")
    for k in range(8):
        # Stack: [..., p_sig, p_cur, out_off, tree_base, d0_cur]
        a.op("DUP1")
        a.push(246 - 10 * k)
        a.op("SHR")
        if k != 0:
            a.push(0x3FF)
            a.op("AND")
        a.op("DUP3")       # tree_base
        if k != 0:
            a.push(k)
            a.op("ADD")
        a.push(10)
        a.op("SHL")
        a.op("OR")         # [..., p_cur, out_off, tree_base, d0_cur, t0]

        a.op("DUP1")
        a.push(192)
        a.op("SHL")
        a.push(0x22)
        a.op("MSTORE")
        a.op("DUP5")       # p_cur
        if k != 0:
            a.push(220 * k)
            a.op("ADD")
        a.op("CALLDATALOAD")
        a.push(0x2A)
        a.op("MSTORE")
        a.push(0x3E)
        a.push(0)
        a.op("KECCAK256")
        # Stack: [..., p_cur, out_off, tree_base, d0_cur, t0, h0] -> p_cur is DUP6!
        emit_merkle_levels(a, f"fl{k}", "DUP6", 10, 20 + 220 * k, const_top_idx=None)
        # Stack: [..., p_cur, out_off, tree_base, d0_cur, h_root]
        a.op("DUP4")       # out_off
        if k != 0:
            a.push(20 * k)
            a.op("ADD")
        a.op("MSTORE")

    # Advance: d0_cur <<= 80, tree_base += 8, out_off += 160, p_cur += 1760
    a.push(80)
    a.op("SHL")
    a.op("SWAP1")
    a.push(8)
    a.op("ADD")
    a.op("SWAP1")
    a.op("SWAP2")
    a.push(160)
    a.op("ADD")
    a.op("SWAP2")
    a.op("SWAP3")
    a.push(1760)
    a.op("ADD")
    a.op("SWAP3")
    # Stack: [..., p_sig, p_cur', out_off', tree_base', d0_cur']
    a.push(16)
    a.op("DUP3")           # tree_base'
    a.op("LT")             # tree_base' < 16
    a.jumpi("fors_loop")

    # Tree 16 (last FORS tree, consumes d0_cur', drops tree_base', out_off', p_cur')
    # Stack: [..., p_sig, p_cur', out_off', tree_base', d0_cur']
    a.push(246)
    a.op("SHR")
    a.push(16 << 10)
    a.op("OR")             # t0 for tree 16
    a.op("SWAP1")
    a.op("POP")            # drop tree_base'
    a.op("SWAP1")
    a.op("POP")            # drop out_off'
    # Stack: [..., p_sig, p_cur' (= p_sig + 3540), t0]
    a.op("DUP1")
    a.push(192)
    a.op("SHL")
    a.push(0x22)
    a.op("MSTORE")
    a.op("DUP2")           # p_cur'
    a.op("CALLDATALOAD")
    a.push(0x2A)
    a.op("MSTORE")
    a.push(0x3E)
    a.push(0)
    a.op("KECCAK256")      # [..., p_sig, p_cur', t0, h0]
    emit_merkle_levels(a, "f16", "DUP3", 10, 20, const_top_idx=16)
    a.push(0x8A + 20 * 16)
    a.op("MSTORE")
    a.op("POP")            # drop p_cur' -> Stack: [tail, tree, lay0, leaf0, p_sig]

    # FORS public key (bottom message M0): 42 + 17*20 = 382 bytes
    a.push(382)
    a.push(0x60)
    a.op("KECCAK256")      # [tail, tree, lay0, leaf0, p_sig, M0]

    # =========================================================================
    # 3. Hypertree Layers 0, 1, 2 (heights 5, 5, 20)
    # =========================================================================
    # --- Layer 0 WOTS (offset 3760) ---
    a.push_label("wots_ret_0")
    a.op("SWAP1")
    a.op("DUP3")
    a.push(3760)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP6")
    a.op("DUP6")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_0")

    # --- Layer 0 Path5 (offset 4564) ---
    a.op("SWAP3")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x0A)
    a.op("MSTORE")
    a.op("SWAP2")
    a.op("DUP3")
    a.push(4564)
    a.op("ADD")
    a.op("SWAP2")
    a.op("SWAP1")
    emit_merkle_levels(a, "p5_0", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # --- Layer 1 setup ---
    a.op("SWAP2")
    a.op("DUP1")
    a.push(0x1F)
    a.op("AND")
    a.op("SWAP1")
    a.push(5)
    a.op("SHR")
    a.op("DUP1")
    a.push(104)
    a.op("SHL")
    a.op("DUP6")
    a.push(1 << 168)
    a.op("OR")
    a.op("OR")
    a.op("SWAP1")
    a.op("SWAP4")

    # --- Layer 1 WOTS (offset 4664) ---
    a.push_label("wots_ret_1")
    a.op("SWAP1")
    a.op("DUP5")
    a.push(4664)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP4")
    a.op("DUP6")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_1")

    # --- Layer 1 Path5 (offset 5468) ---
    a.op("SWAP1")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x0A)
    a.op("MSTORE")
    a.op("DUP3")
    a.push(5468)
    a.op("ADD")
    a.op("SWAP2")
    a.op("SWAP1")
    emit_merkle_levels(a, "p5_1", "DUP3", 5, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # --- Layer 2 setup (leaf2 = tree1 & 0xfffff, tree2 = tree1 >> 20) ---
    a.op("SWAP3")
    a.push(2 << 168)
    a.op("OR")
    a.op("DUP3")
    a.push(20)
    a.op("SHR")
    a.push(104)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP2")
    a.push(0xFFFFF)
    a.op("AND")
    a.op("SWAP1")
    a.op("SWAP3")

    # --- Layer 2 WOTS (offset 5568) ---
    a.push_label("wots_ret_2")
    a.op("SWAP1")
    a.op("DUP5")
    a.push(5568)
    a.op("ADD")
    a.op("SWAP1")
    a.op("DUP5")
    a.op("DUP5")
    a.push(64)
    a.op("SHL")
    a.op("OR")
    a.op("SWAP1")
    a.jump("sub_wots")
    a.jumpdest("wots_ret_2")

    # --- Layer 2 Path20 (offset 6372) ---
    a.op("SWAP2")
    a.push(2 << 96)
    a.op("OR")
    a.push(0x0A)
    a.op("MSTORE")
    a.op("SWAP1")
    a.op("SWAP2")
    a.push(6372)
    a.op("ADD")
    a.op("SWAP2")
    emit_merkle_levels(a, "p20", "DUP3", 20, 0, const_top_idx=0)
    a.op("SWAP1")
    a.op("POP")

    # =========================================================================
    # 4. Final Check & Branchless Dual-Mode Return
    # =========================================================================
    a.push(MASK20)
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
    # Subroutine: sub_wots (40 inlined 16-byte-stride chains, T = 375)
    # =========================================================================
    a.jumpdest("sub_wots")
    # Stack: [..., ret_pc, p, base, M]
    a.op("DUP2")
    a.push(7 << 96)
    a.op("OR")
    a.push(0x0A)
    a.op("MSTORE")
    a.push(0x2A)
    a.op("MSTORE")
    a.op("DUP2")
    a.op("CALLDATALOAD")
    a.push(0x3E)
    a.op("MSTORE")
    a.push(0x42)
    a.push(0)
    a.op("KECCAK256")  # [..., ret_pc, p, base, digits]

    a.op("SWAP1")
    a.op("DUP1")
    a.push(1 << 96)
    a.op("OR")
    a.push(0x6A)
    a.op("MSTORE")
    a.push(0x0A)
    a.op("MSTORE")     # [..., ret_pc, p, digits] (byte 0x25 is 0!)

    # Shift digits >> 96 ONCE into d96 (160 bits = 40 nibbles) and check SWAR digit-sum == 375
    a.push(96)
    a.op("SHR")        # [..., ret_pc, p, d96]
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
    a.push(SWAR_MUL_10_SHL96)
    a.op("MUL")
    a.push(240)
    a.op("SHR")
    a.push(375)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    def emit_inlined_chain_body_16(chain_idx: int):
        for step in range(15):
            a.jumpdest(f"c{chain_idx}_s{step}")  # 1B
            if step == 0:
                a.op("PUSH0")                    # 1B
                a.push_exact(3, 0x29)            # 4B
            else:
                a.push_exact(1, step)            # 2B
                a.push_exact(2, 0x29)            # 3B
            a.op("MSTORE8")                      # 1B
            a.push_exact(2, 0x2A)                # 3B
            a.op("MSTORE")                       # 1B
            a.push_exact(2, 0x3E)                # 3B
            a.op("PUSH0")                        # 1B
            a.op("KECCAK256")                    # 1B -> 16B exact!
        a.jumpdest(f"c{chain_idx}_s15")
        a.push(0x8A + 20 * chain_idx)
        a.op("MSTORE")

    for i in range(40):
        if i != 0:  # byte 0x25 is already 0 for chain 0!
            a.push(i)
            a.push(0x25)
            a.op("MSTORE8")
        a.op("DUP2")          # p
        a.push(4 + 20 * i)
        a.op("ADD")
        a.op("CALLDATALOAD")  # [..., ret_pc, p, d96, v]
        if i < 38:
            a.op("DUP2")      # d96
            a.push(152 - 4 * i)
            a.op("SHR")
            a.push(0xF0)
            a.op("AND")
        elif i == 38:
            a.op("DUP2")      # d96
            a.push(0xF0)
            a.op("AND")
        else:
            a.op("SWAP1")     # consumes d96
            a.push(4)
            a.op("SHL")
            a.push(0xF0)
            a.op("AND")
        a.push_label(f"c{i}_s0")
        a.op("ADD")
        a.op("JUMP")
        emit_inlined_chain_body_16(i)

    a.op("POP")  # drop p -> [..., ret_pc]
    # WOTS public key: 42 + 40*20 = 842 bytes
    a.push(842)
    a.push(0x60)
    a.op("KECCAK256")  # [..., ret_pc, pk]
    a.op("SWAP1")
    a.op("JUMP")

    bytecode = a.assemble()
    for ci in range(40):
        b0 = a.labels[f"c{ci}_s0"]
        for s in range(16):
            assert a.labels[f"c{ci}_s{s}"] == b0 + 16 * s, f"stride mismatch c{ci}_s{s}"
    return bytecode


def emit_solidity(runtime: bytes) -> str:
    n = len(runtime)
    assert n <= 24576, f"Runtime bytecode {n} exceeds EIP-170 limit (24576)"
    hex_str = runtime.hex()
    return f"""// SPDX-License-Identifier: MIT
// Auto-generated by scripts/generate_lean_sphincs_handrolled.py — do not edit manually.
// Target spec: ethereum/lean-sphincs commit b8baf1b (leanSPHINCS:160-v1, n=20, h=20+5+5, FORS 17x10, WOTS+C v=40,w=16,T=375).
// Runtime bytecode size: {n} bytes (EIP-170 limit: 24,576 bytes).
// Natively implements BOTH:
//   - ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool
//   - IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4
pragma solidity ^0.8.24;

contract LeanSphincsVerifierHandrolled {{
    constructor() {{
        bytes memory runtime =
            hex"{hex_str}";
        assembly ("memory-safe") {{
            return(add(runtime, 32), mload(runtime))
        }}
    }}
}}
"""


if __name__ == "__main__":
    rt = build_runtime()
    print(f"Assembled LeanSphincsVerifierHandrolled runtime: {len(rt)} bytes (EIP-170 headroom: {24576 - len(rt)} B)")
    out_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "src", "utils", "LeanSphincsVerifierHandrolled.sol",
    )
    with open(out_path, "w") as f:
        f.write(emit_solidity(rt))
    print(f"Wrote {out_path}")
