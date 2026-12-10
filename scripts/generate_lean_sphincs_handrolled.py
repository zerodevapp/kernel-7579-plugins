#!/usr/bin/env python3
"""Hand-assembled extreme-optimized EVM bytecode generator for Ethereum's finalized leanSPHINCS verifier
(`ethereum/lean-sphincs` commit `164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`).

Generates `src/utils/LeanSphincsVerifierHandrolled.sol`, a single deployed contract
implementing BOTH:
  - `ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool`
  - `IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4`

Key EVM-level optimizations over upstream Solidity/Yul `LeanSphincs.sol` (81,967 gas warm):
  1. Native dual-selector dispatch: eliminates the +4,600 gas ERC-7913 wrapper hop & 5,646B copy.
  2. 36 inlined computed-`JUMP` fallthrough WOTS+C chains inside `sub_wots`, padded to an exact
     16-byte stride using zero-extra-gas `PUSH2` immediates (`0x0027`, `0x0028`, `0x003A`):
     - Even chains compute the jump offset directly as `byte_k & 0xF0` (zero `SHR`, zero `MUL`!).
     - Odd chains use `(byte_k & 0x0F) << 4` (3-gas `SHL` instead of 5-gas `MUL`).
     - Zero return jumps, zero binary-tree branches, zero per-step loop overhead.
  3. All 16 FORS trees fully inlined with compile-time calldata offsets, direct `d0` bitfield slicing
     (no per-tree `d0` shift), `MSTORE(0x20, t0 << 192)` level-0 ADRS writes, constant `fors_base_1`
     level-1 writes, compile-time constant `MSTORE8(0x26, tree_idx >> (lvl-2))` on trees 0..7,
     `MSTORE8`-only updates on levels 7..9, and constant `MSTORE8(0x27, tree_idx)` on level 10.
  4. Zero-`CALLDATACOPY` Merkle steps (`CALLDATALOAD` + 1-branch `SWAP1` + `MSTORE(0x28)/MSTORE(0x3a)`),
     inlined `path18`, and `MSTORE8`-only ADRS across all 5 levels of `path5` and top 8 levels of `path18`.
  5. Clean stack-consuming subroutine calls and byte-pair nibble decoding (`BYTE(k, digits)`).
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
MEM_P_SIG = 0x340
MEM_TAIL = 0x360
MEM_PAD_BAD = 0x380
MEM_IS_7913 = 0x3A0
MEM_TREE = 0x3C0
MEM_LEAF = 0x3E0
MEM_LAY = 0x400

MASK18 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF0000000000000000000000000000
SEL_LEAN_SPHINCS = 0xF2FD7E98  # verify(bytes32,bytes32,bytes32,bytes32,bytes)
SEL_ERC7913 = 0x024AD318       # verify(bytes,bytes32,bytes)
ERC7913_OK = 0x024AD318 << 224
ERC7913_FAIL = 0xFFFFFFFF << 224

CONTEXT_WORD_36 = 0x286C65616E535048494E43533A6E31383A68352E352E31383A6B3136613130
CONTEXT_WORD_40 = 0x4E43533A6E31383A68352E352E31383A6B313661313077313676333654333430

SWAR_MASK_NIB = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
SWAR_MASK_BYTE = 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF
SWAR_MUL_9 = 0x000100010001000100010001000100010001


def emit_inlined_fors_tree(a: Asm, tree_idx: int):
    """Fully inlined FORS tree `tree_idx` (0..15).
    Precondition: memory[0x08..0x1F] already holds `tail || tree || type=3 || leaf`.
    Entry stack: [d0, p, fors_base_1]  (where fors_base_1 = fors_base | (1 << 32))
    Exit  stack: [d0, p, fors_base_1]  (for tree_idx < 15), or [] (for tree_idx == 15)
    """
    p_base = 18 + 198 * tree_idx
    shift_amt = 246 - 10 * tree_idx

    # 1. Extract t0 = (tree_idx << 10) | ((d0 >> shift_amt) & 0x3FF)
    #    For tree_idx == 15, consume d0? Keep stack uniform during levels 0..10, drop at end.
    a.op("DUP3")  # d0
    a.push(shift_amt)
    a.op("SHR")
    if tree_idx != 0:
        a.push(0x3FF)
        a.op("AND")
        a.push(tree_idx << 10)
        a.op("OR")
    # Stack: [d0, p, fors_base_1, t0]

    # 2. Level 0 leaf hash:
    #    Write 0x20..0x27 = (0 << 224) | (t0 << 192) BEFORE MSTORE(0x28, sk)!
    a.op("DUP1")
    a.push(192)
    a.op("SHL")
    a.push(0x20)
    a.op("MSTORE")
    a.op("DUP3")  # p
    a.push(p_base)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(0x28)
    a.op("MSTORE")
    a.push(0x3A)
    a.push(0)
    a.op("KECCAK256")
    # Stack: [d0, p, fors_base_1, t0, h0]

    # 3. Level 1: ADRS = fors_base_1 | (t0 >> 1) (constant fors_base_1, zero ADD/SWAP!)
    a.op("DUP4")  # p
    a.push(p_base + 18)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(1)
    a.op("DUP4")  # t0
    a.op("AND")
    a.jumpi(f"f{tree_idx}_ns_1")
    a.op("SWAP1")
    a.jumpdest(f"f{tree_idx}_ns_1")
    a.push(0x28)
    a.op("MSTORE")
    a.push(0x3A)
    a.op("MSTORE")
    # Stack: [d0, p, fors_base_1, t0]
    a.push(1)
    a.op("SHR")   # t1
    a.op("DUP2")  # fors_base_1
    a.op("DUP2")  # t1
    a.op("OR")
    a.push(0x08)
    a.op("MSTORE")
    a.push(0x4C)
    a.push(0)
    a.op("KECCAK256")
    # Stack: [d0, p, fors_base_1, t1, h1]

    if tree_idx <= 7:
        # Trees 0..7: byte 0x26 at level lvl (2..9) is compile-time constant `tree_idx >> (lvl - 2)`!
        # At level 1, byte 0x26 was `(tree_idx << 1) | bit`, so it is ALWAYS unknown entering level 2.
        prev_b26 = None
        for lvl in range(2, 10):
            sib_off = p_base + 18 * lvl
            a.op("DUP4")  # p
            a.push(sib_off)
            a.op("ADD")
            a.op("CALLDATALOAD")
            a.push(1)
            a.op("DUP4")  # t
            a.op("AND")
            a.jumpi(f"f{tree_idx}_ns_{lvl}")
            a.op("SWAP1")
            a.jumpdest(f"f{tree_idx}_ns_{lvl}")
            a.push(0x28)
            a.op("MSTORE")
            a.push(0x3A)
            a.op("MSTORE")
            # [d0, p, fors_base_1, t]
            a.push(1)
            a.op("SHR")
            a.push(lvl)
            a.push(0x23)
            a.op("MSTORE8")
            b26 = tree_idx >> (lvl - 2)
            if b26 != prev_b26:
                a.push(b26)
                a.push(0x26)
                a.op("MSTORE8")
                prev_b26 = b26
            a.op("DUP1")
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")
    else:
        # Trees 8..15: levels 2..6 mutate a working `base` (in place on tree 15, DUP3 copy on trees 8..14).
        if tree_idx < 15:
            # [d0, p, fors_base_1, t1, h1] -> [d0, p, fors_base_1, b_cur, t1, h1]
            a.op("DUP3")
            a.op("SWAP2")
            a.op("SWAP1")
            p_dup = "DUP5"
        else:
            # Tree 15 mutates fors_base_1 directly (no copy, no restore!)
            p_dup = "DUP4"

        idx_top = True
        for lvl in range(2, 7):
            sib_off = p_base + 18 * lvl
            a.op(p_dup)  # p
            a.push(sib_off)
            a.op("ADD")
            a.op("CALLDATALOAD")
            a.push(1)
            a.op("DUP4" if idx_top else "DUP5")
            a.op("AND")
            a.jumpi(f"f{tree_idx}_ns_{lvl}")
            a.op("SWAP1")
            a.jumpdest(f"f{tree_idx}_ns_{lvl}")
            a.push(0x28)
            a.op("MSTORE")
            a.push(0x3A)
            a.op("MSTORE")
            if idx_top:
                a.push(1)
                a.op("SHR")
                a.op("SWAP1")
                a.push(1 << 32)
                a.op("ADD")
                a.op("DUP1")
                a.op("DUP3")
                a.op("OR")
                a.push(0x08)
                a.op("MSTORE")
                idx_top = False
            else:
                a.push(1 << 32)
                a.op("ADD")
                a.op("SWAP1")
                a.push(1)
                a.op("SHR")
                a.op("DUP1")
                a.op("DUP3")
                a.op("OR")
                a.push(0x08)
                a.op("MSTORE")
                idx_top = True
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")

        # After lvl=6 (5 iterations: lvl 2->F, 3->T, 4->F, 5->T, 6->F -> idx_top is False!)
        # Stack: [..., t6, b_cur, h6]. Drop b_cur (or keep fors_base_1 on tree 15) -> [d0, p, fors_base_1, t6, h6]!
        assert not idx_top
        if tree_idx < 15:
            # [d0, p, fors_base_1, t6, b_cur, h6] -> SWAP1; POP -> [d0, p, fors_base_1, t6, h6]
            a.op("SWAP1")
            a.op("POP")
        else:
            # [d0, p, t6, b_cur, h6] -> SWAP1; POP -> [d0, p, t6, h6]
            a.op("SWAP1")
            a.op("POP")

        # Levels 7..9: byte 0x26 is already 0 from lvl=6!
        p_dup_hi = "DUP4" if tree_idx < 15 else "DUP3"
        for lvl in range(7, 10):
            sib_off = p_base + 18 * lvl
            a.op(p_dup_hi)  # p
            a.push(sib_off)
            a.op("ADD")
            a.op("CALLDATALOAD")
            a.push(1)
            a.op("DUP4")  # t
            a.op("AND")
            a.jumpi(f"f{tree_idx}_ns_{lvl}")
            a.op("SWAP1")
            a.jumpdest(f"f{tree_idx}_ns_{lvl}")
            a.push(0x28)
            a.op("MSTORE")
            a.push(0x3A)
            a.op("MSTORE")
            a.push(1)
            a.op("SHR")
            a.push(lvl)
            a.push(0x23)
            a.op("MSTORE8")
            a.op("DUP1")
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")

    # Level 10: t10 is compile-time constant `tree_idx`!
    # Stack: [d0, p, fors_base_1, t9, h9] (trees 0..14) or [d0, p, t9, h9] (tree 15)
    p_dup_10 = "DUP4" if tree_idx < 15 else "DUP3"
    a.op(p_dup_10)  # p
    a.push(p_base + 180)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(1)
    a.op("DUP4")  # t9
    a.op("AND")
    a.jumpi(f"f{tree_idx}_ns_10")
    a.op("SWAP1")
    a.jumpdest(f"f{tree_idx}_ns_10")
    a.push(0x28)
    a.op("MSTORE")
    a.push(0x3A)
    a.op("MSTORE")
    a.op("POP")  # pop t9
    a.push(10)
    a.push(0x23)
    a.op("MSTORE8")
    a.push(tree_idx)
    a.push(0x27)
    a.op("MSTORE8")
    a.push(0x4C)
    a.push(0)
    a.op("KECCAK256")
    a.push(0x88 + 18 * tree_idx)
    a.op("MSTORE")
    if tree_idx == 15:
        a.op("POP")  # pop p
        a.op("POP")  # pop d0


def emit_path5(a: Asm):
    """Height-5 Merkle path subroutine (`idx < 32`, 1-byte index -> `MSTORE8`-only ADRS updates!).
    Entry stack: [ret_pc, p, base, idx, h0]
    Exit  stack: [h_root]  (jumps to ret_pc)
    """
    a.op("SWAP2")
    a.push(0x08)
    a.op("MSTORE")
    a.op("SWAP1")
    # Stack: [ret_pc, p, idx, h]
    for lvl in range(1, 6):
        sib_off = 18 * (lvl - 1)
        is_last = (lvl == 5)
        a.op("DUP3")  # p
        if sib_off != 0:
            a.push(sib_off)
            a.op("ADD")
        a.op("CALLDATALOAD")
        a.push(1)
        a.op("DUP4")
        a.op("AND")
        a.jumpi(f"p5_ns_{lvl}")
        a.op("SWAP1")
        a.jumpdest(f"p5_ns_{lvl}")
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.op("MSTORE")
        if is_last:
            a.op("POP")  # pop idx
            a.op("POP")  # pop p
            a.push(5)
            a.push(0x23)
            a.op("MSTORE8")
            a.push(0)
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")
            a.op("SWAP1")
            a.op("JUMP")
        else:
            a.push(1)
            a.op("SHR")
            a.push(lvl)
            a.push(0x23)
            a.op("MSTORE8")
            a.op("DUP1")
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")


def emit_inlined_path18(a: Asm):
    """Inlined Height-18 Merkle path (Layer 2, called exactly once).
    Entry stack: [p, base, idx, h0]
    Exit  stack: [h_root]
    """
    idx_top = True
    for lvl in range(1, 11):
        sib_off = 18 * (lvl - 1)
        a.op("DUP4")  # p
        if sib_off != 0:
            a.push(sib_off)
            a.op("ADD")
        a.op("CALLDATALOAD")
        a.push(1)
        a.op("DUP4" if idx_top else "DUP5")
        a.op("AND")
        lbl_ns = f"p18_ns_{lvl}"
        a.jumpi(lbl_ns)
        a.op("SWAP1")
        a.jumpdest(lbl_ns)
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.op("MSTORE")
        if idx_top:
            a.push(1)
            a.op("SHR")
            a.op("SWAP1")
            a.push(1 << 32)
            a.op("ADD")
            a.op("DUP1")
            a.op("DUP3")
            a.op("OR")
            a.push(0x08)
            a.op("MSTORE")
            idx_top = False
        else:
            a.push(1 << 32)
            a.op("ADD")
            a.op("SWAP1")
            a.push(1)
            a.op("SHR")
            a.op("DUP1")
            a.op("DUP3")
            a.op("OR")
            a.push(0x08)
            a.op("MSTORE")
            idx_top = True
        a.push(0x4C)
        a.push(0)
        a.op("KECCAK256")

    # After lvl=10 (even -> idx_top is True!): [p, base+10<<32, idx10, h10], idx10 <= 255, mem[0x25..0x26] == 0!
    a.op("SWAP2")
    a.op("POP")
    a.op("SWAP1")
    for lvl in range(11, 19):
        sib_off = 18 * (lvl - 1)
        is_last = (lvl == 18)
        a.op("DUP3")  # p
        a.push(sib_off)
        a.op("ADD")
        a.op("CALLDATALOAD")
        a.push(1)
        a.op("DUP4")
        a.op("AND")
        a.jumpi(f"p18_ns_{lvl}")
        a.op("SWAP1")
        a.jumpdest(f"p18_ns_{lvl}")
        a.push(0x28)
        a.op("MSTORE")
        a.push(0x3A)
        a.op("MSTORE")
        if is_last:
            a.op("POP")  # pop idx
            a.op("POP")  # pop p
            a.push(18)
            a.push(0x23)
            a.op("MSTORE8")
            a.push(0)
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
            a.push(0)
            a.op("KECCAK256")
        else:
            a.push(1)
            a.op("SHR")
            a.push(lvl)
            a.push(0x23)
            a.op("MSTORE8")
            a.op("DUP1")
            a.push(0x27)
            a.op("MSTORE8")
            a.push(0x4C)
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

    a.push(0)
    a.push(MEM_IS_7913)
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
    a.push(MEM_P_SIG)
    a.op("MSTORE")

    a.push(0x04)
    a.op("CALLDATALOAD")  # P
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
    a.push(MEM_PAD_BAD)
    a.op("MSTORE")
    a.push(0x80)
    a.op("MSTORE")
    a.push(0x44)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0x24)
    a.op("CALLDATALOAD")  # root
    a.jump("core_verify")

    # -------------------------------------------------------------------------
    # Entry B: IERC7913SignatureVerifier.verify(bytes key, bytes32 hash, bytes sig)
    # -------------------------------------------------------------------------
    a.jumpdest("entry_erc7913")
    a.push(100)
    a.op("CALLDATASIZE")
    a.op("LT")
    a.jumpi("bad_calldata")

    a.push(1)
    a.push(MEM_IS_7913)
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
    a.push(MEM_P_SIG)
    a.op("MSTORE")

    a.push(0x24)
    a.op("CALLDATALOAD")
    a.push(0x60)
    a.op("MSTORE")
    a.push(0)
    a.push(0x80)
    a.op("MSTORE")
    a.push(0)
    a.push(MEM_PAD_BAD)
    a.op("MSTORE")

    a.op("DUP1")
    a.op("CALLDATALOAD")
    a.push(MASK18)
    a.op("AND")
    a.op("SWAP1")
    a.push(18)
    a.op("ADD")
    a.op("CALLDATALOAD")
    a.push(MASK18)
    a.op("AND")

    # =========================================================================
    # 1. Core Verification: Digest + Setup (Stack: [P, root])
    # =========================================================================
    a.jumpdest("core_verify")
    a.op("DUP1")
    a.push(MEM_ROOT)
    a.op("MSTORE")
    a.push(MEM_P_SIG)
    a.op("MLOAD")
    a.op("CALLDATALOAD")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP2")
    a.push(0x12)
    a.op("MSTORE")
    a.push(0x24)
    a.op("MSTORE")
    a.push(CONTEXT_WORD_36)
    a.push(0x36)
    a.op("MSTORE")
    a.push(CONTEXT_WORD_40)
    a.push(0x40)
    a.op("MSTORE")
    a.push(0x84)
    a.push(0)
    a.op("KECCAK256")  # [P, d0]

    a.op("SWAP1")      # [d0, P]
    a.op("DUP1")
    a.push(0)
    a.op("MSTORE")
    a.op("DUP1")
    a.push(0x60)
    a.op("MSTORE")
    a.push(112)
    a.op("SHR")
    a.push(176)
    a.op("SHL")        # [d0, tail]
    a.op("DUP1")
    a.push(MEM_TAIL)
    a.op("MSTORE")

    a.op("DUP2")
    a.push(72)
    a.op("SHR")
    a.push(0x7FFFFF)
    a.op("AND")        # [d0, tail, tree]
    a.op("DUP1")
    a.push(MEM_TREE)
    a.op("MSTORE")
    a.push(104)
    a.op("SHL")
    a.op("OR")         # [d0, lay0]
    a.op("DUP1")
    a.push(MEM_LAY)
    a.op("MSTORE")

    a.op("DUP2")       # d0
    a.push(64)
    a.op("SHR")
    a.push(0x1F)
    a.op("AND")        # [d0, lay0, leaf]
    a.op("DUP1")
    a.push(MEM_LEAF)
    a.op("MSTORE")
    a.push(64)
    a.op("SHL")
    a.op("OR")         # [d0, layLeaf]

    a.op("DUP1")
    a.push(4 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")

    # Pre-seed memory[0x08..0x1F] ONCE with fors_base (`type=3`), and keep `fors_base_1 = fors_base | (1<<32)` on stack!
    a.push((3 << 96) | (1 << 32))
    a.op("OR")         # [d0, fors_base_1]
    a.op("DUP1")
    a.push(0x08)
    a.op("MSTORE")
    a.push(MEM_P_SIG)
    a.op("MLOAD")      # [d0, fors_base_1, p]
    a.op("SWAP1")      # [d0, p, fors_base_1]

    # =========================================================================
    # 2. All 16 FORS Trees Fully Inlined (Stack: [d0, p, fors_base_1] -> [])
    # =========================================================================
    for tree_idx in range(16):
        emit_inlined_fors_tree(a, tree_idx)

    # FORS public key (bottom message M0)
    a.push(328)
    a.push(0x60)
    a.op("KECCAK256")  # [M0]

    # =========================================================================
    # 3. Hypertree Layers 0, 1, 2 (stack holds single message [M] between steps)
    # =========================================================================
    # Clean stack-consuming call helpers (no trailing SWAP1+POP!):
    def call_wots(layer: int, sig_offset: int, base_expr_fn):
        # Entry: [M]
        a.push_label(f"wots_ret_{layer}")
        a.op("SWAP1")  # [ret_pc, M]
        a.push(MEM_P_SIG)
        a.op("MLOAD")
        a.push(sig_offset)
        a.op("ADD")
        a.op("SWAP1")  # [ret_pc, p, M]
        base_expr_fn()
        a.op("SWAP1")  # [ret_pc, p, base, M]
        a.jump("sub_wots")
        a.jumpdest(f"wots_ret_{layer}")
        # Exit: [pk]

    def call_path5(ret_lbl: str, sig_offset: int, base_expr_fn):
        # Entry: [h0]
        a.push_label(ret_lbl)
        a.op("SWAP1")  # [ret_pc, h0]
        a.push(MEM_P_SIG)
        a.op("MLOAD")
        a.push(sig_offset)
        a.op("ADD")
        a.op("SWAP1")  # [ret_pc, p, h0]
        base_expr_fn()
        a.op("SWAP1")  # [ret_pc, p, base, h0]
        a.push(MEM_LEAF)
        a.op("MLOAD")
        a.op("SWAP1")  # [ret_pc, p, base, idx, h0]
        a.jump("sub_path5")
        a.jumpdest(ret_lbl)
        # Exit: [root]

    def push_lay_leaf():
        a.push(MEM_LAY)
        a.op("MLOAD")
        a.push(MEM_LEAF)
        a.op("MLOAD")
        a.push(64)
        a.op("SHL")
        a.op("OR")

    def push_lay_tree():
        a.push(MEM_LAY)
        a.op("MLOAD")
        a.push(2 << 96)
        a.op("OR")

    # Layer 0
    call_wots(0, 3186, push_lay_leaf)
    call_path5("path_ret_0", 3838, push_lay_tree)

    # Layer 1
    a.push(MEM_TREE)
    a.op("MLOAD")
    a.op("DUP1")
    a.push(0x1F)
    a.op("AND")
    a.push(MEM_LEAF)
    a.op("MSTORE")
    a.push(5)
    a.op("SHR")
    a.op("DUP1")
    a.push(MEM_TREE)
    a.op("MSTORE")
    a.push(104)
    a.op("SHL")
    a.push(MEM_TAIL)
    a.op("MLOAD")
    a.push(1 << 168)
    a.op("OR")
    a.op("OR")
    a.push(MEM_LAY)
    a.op("MSTORE")

    call_wots(1, 3928, push_lay_leaf)
    call_path5("path_ret_1", 4580, push_lay_tree)

    # Layer 2
    a.push(MEM_TREE)
    a.op("MLOAD")
    a.op("DUP1")
    a.push(0x3FFFF)
    a.op("AND")
    a.push(MEM_LEAF)
    a.op("MSTORE")
    a.push(18)
    a.op("SHR")
    a.push(104)
    a.op("SHL")
    a.push(MEM_TAIL)
    a.op("MLOAD")
    a.push(2 << 168)
    a.op("OR")
    a.op("OR")
    a.push(MEM_LAY)
    a.op("MSTORE")

    call_wots(2, 4670, push_lay_leaf)
    # Inlined Layer-2 Height-18 Merkle path (entry: [h0] -> prepare [p, base, idx, h0])
    a.push(MEM_P_SIG)
    a.op("MLOAD")
    a.push(5322)
    a.op("ADD")
    a.op("SWAP1")
    push_lay_tree()
    a.op("SWAP1")
    a.push(MEM_LEAF)
    a.op("MLOAD")
    a.op("SWAP1")
    emit_inlined_path18(a)

    # =========================================================================
    # 4. Final Check & Dual-Mode Return
    # =========================================================================
    a.push(MASK18)
    a.op("AND")
    a.push(MEM_ROOT)
    a.op("MLOAD")
    a.op("EQ")
    a.push(MEM_PAD_BAD)
    a.op("MLOAD")
    a.op("ISZERO")
    a.op("AND")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    a.push(MEM_IS_7913)
    a.op("MLOAD")
    a.jumpi("ret_ok_7913")
    a.push(1)
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_ok_7913")
    a.push(ERC7913_OK)
    a.push(0)
    a.op("MSTORE")
    a.push(32)
    a.push(0)
    a.op("RETURN")

    a.jumpdest("ret_fail")
    a.push(MEM_IS_7913)
    a.op("MLOAD")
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
    # Subroutines: sub_path5 & sub_wots (36 inlined 16-byte-stride chains!)
    # =========================================================================
    a.jumpdest("sub_path5")
    emit_path5(a)

    a.jumpdest("sub_wots")
    # Stack: [ret_pc, p, base, M]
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
    a.op("KECCAK256")  # [ret_pc, p, base, digits]

    a.op("SWAP1")
    a.op("DUP1")
    a.push(1 << 96)
    a.op("OR")
    a.push(0x68)
    a.op("MSTORE")
    a.push(0x08)
    a.op("MSTORE")     # [ret_pc, p, digits] (note: byte 0x23 is 0!)

    # SWAR digit-sum == 340 check
    a.op("DUP1")
    a.push(112)
    a.op("SHR")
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
    a.push(SWAR_MUL_9)
    a.op("MUL")
    a.push(128)
    a.op("SHR")
    a.push(0xFFFF)
    a.op("AND")
    a.push(340)
    a.op("EQ")
    a.op("ISZERO")
    a.jumpi("ret_fail")

    # 36 inlined computed-JUMP fallthrough WOTS+C chains with EXACT 16-byte stride!
    # Padding uses PUSH2 (3 gas, identical to PUSH1!) so zero extra runtime gas per step,
    # while eliminating SHR(4) and MUL(13) from even chains (`byte_k & 0xF0`!) and MUL(13) from odd chains (`<< 4`)!
    def emit_inlined_chain_body_16(chain_idx: int):
        for step in range(15):
            a.jumpdest(f"c{chain_idx}_s{step}")  # 1B
            a.push_exact(1, step)                # 2B (3 gas)
            a.push_exact(2, 0x27)                # 3B (3 gas)
            a.op("MSTORE8")                      # 1B (3 gas)
            a.push_exact(2, 0x28)                # 3B (3 gas)
            a.op("MSTORE")                       # 1B (3 gas)
            a.push_exact(2, 0x3A)                # 3B (3 gas)
            a.op("PUSH0")                        # 1B (2 gas)
            a.op("KECCAK256")                    # 1B (42 gas) -> 16B exact!
        a.jumpdest(f"c{chain_idx}_s15")
        a.push(0x88 + 18 * chain_idx)
        a.op("MSTORE")

    for k in range(18):
        # Stack: [ret_pc, p, digits]
        is_last_pair = (k == 17)
        if not is_last_pair:
            a.op("DUP1")
        a.push(k)
        a.op("BYTE")  # [ret_pc, p, (digits,) byte_k]
        p_dup_wots = "DUP2" if is_last_pair else "DUP3"

        # Even chain i = 2*k (keeps byte_k on stack)
        i_even = 2 * k
        if i_even != 0:  # byte 0x23 is already 0 for chain 0!
            a.push(i_even)
            a.push(0x23)
            a.op("MSTORE8")
        a.op(p_dup_wots)  # p
        a.push(4 + 18 * i_even)
        a.op("ADD")
        a.op("CALLDATALOAD")  # [..., byte_k, v]
        a.op("DUP2")          # byte_k
        a.push(0xF0)
        a.op("AND")           # (d_even << 4) == 16 * d_even!
        a.push_label(f"c{i_even}_s0")
        a.op("ADD")
        a.op("JUMP")
        emit_inlined_chain_body_16(i_even)

        # Odd chain i = 2*k + 1 (consumes byte_k!)
        i_odd = 2 * k + 1
        a.push(i_odd)
        a.push(0x23)
        a.op("MSTORE8")
        a.op(p_dup_wots)  # p
        a.push(4 + 18 * i_odd)
        a.op("ADD")
        a.op("CALLDATALOAD")  # [..., byte_k, v]
        a.op("SWAP1")         # [..., v, byte_k]
        a.push(0x0F)
        a.op("AND")           # d_odd
        a.push(4)
        a.op("SHL")           # 16 * d_odd
        a.push_label(f"c{i_odd}_s0")
        a.op("ADD")
        a.op("JUMP")
        emit_inlined_chain_body_16(i_odd)

    # Stack: [ret_pc, p] (digits already consumed on k == 17!) -> pop p, return keccak256(0x60, 688)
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
