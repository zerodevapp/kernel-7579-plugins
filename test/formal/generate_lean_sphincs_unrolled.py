"""Generate LeanSphincsVerifierUnrolled.sol: hand-assembled EVM bytecode verifier.

Computes the exact same Keccak-256 transcript as `LeanSphincsVerifierEVM` and implements both
`ILeanSphincsVerifier` and `IERC7913SignatureVerifier` natively over a single verification core.

Key architectural optimizations over Solc-compiled Yul:
  1. Computed-JUMP WOTS+C chains: each chain step (0, 1, 2) is a fixed 64-byte fallthrough block
     with zero-gas PUSH-width padding, dispatched in one `ADD + JUMP` via `(digits >> shift) & 0xc0`
     with zero `JUMPI`s, zero return `JUMP`s, and zero `EQ`/`LT` comparisons.
  2. Hoisted 24-byte ADRS prefixes (`0x10..0x27`) written once per phase, updating only `0x28..0x2f`.
  3. Bulk per-layer `CALLDATACOPY` into `0x4c0..0x963` (4B counter + 1024B WOTS+C opening + HT path)
     so counter, all 64 WOTS+C openings, and all 26 HT path siblings use constant-address `MLOAD`.
  4. Branch-swap `MSTORE(0x30)` + `MSTORE(0x40)` Merkle steps with `1 << 191` pinned on stack
     (1-byte `DUP`, zero `SHR 187`, zero `CALLDATACOPY`, zero `SUB`).
  5. Unrolled FORS loop (`FORS_UNROLL = 12`, 2 iterations for all 24 trees) with single-shift `first`.
  6. Native dual `ILeanSphincsVerifier` + `IERC7913SignatureVerifier` dispatch sharing one core.

    python3 test/formal/generate_lean_sphincs_unrolled.py > src/utils/LeanSphincsVerifierUnrolled.sol
"""

OP = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03,
    "LT": 0x10, "GT": 0x11, "EQ": 0x14, "ISZERO": 0x15,
    "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19, "BYTE": 0x1A,
    "SHL": 0x1B, "SHR": 0x1C,
    "KECCAK256": 0x20,
    "CALLVALUE": 0x34, "CALLDATALOAD": 0x35, "CALLDATASIZE": 0x36, "CALLDATACOPY": 0x37,
    "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "MSTORE8": 0x53,
    "JUMP": 0x56, "JUMPI": 0x57, "JUMPDEST": 0x5B, "PUSH0": 0x5F,
    "RETURN": 0xF3, "REVERT": 0xFD,
}
for _i in range(1, 17):
    OP[f"DUP{_i}"] = 0x7F + _i
    OP[f"SWAP{_i}"] = 0x8F + _i

LO128 = (1 << 128) - 1
U64_MAX = (1 << 64) - 1
BIT191 = 1 << 191
BIT192 = 1 << 192
LEAF_MASK_192 = 0x3FF << 192
ERC7913_MAGIC_WORD = 0x024AD318 << 224
ERC7913_INVALID_WORD = 0xFFFFFFFF << 224
FORS_BUF = 0x4C0     # 8-tree (1408B) FORS batch buffer (0x4c0..0xa3f), reused by HT layers (0x4c0..0x963)
PACKED_SLOT = 0xA60  # outside hash (0x00..0x5f), list (0x80..0x4af), and shared batch buffer (0x4c0..0xa3f)
FORS_UNROLL = 8      # 3 iterations * 8 trees = 24 trees


class Asm:
    """Minimal two-pass EVM bytecode assembler with fixed-width PUSH2 label references."""

    def __init__(self):
        self.code = bytearray()
        self.labels = {}
        self.fixups = []
        self._uid = 0

    def uid(self, prefix="L"):
        self._uid += 1
        return f"{prefix}_{self._uid}"

    def pc(self):
        return len(self.code)

    def op(self, *names):
        for name in names:
            self.code.append(OP[name])

    def label(self, name, jumpdest=True):
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = len(self.code)
        if jumpdest:
            self.code.append(OP["JUMPDEST"])

    def push_label(self, name):
        self.code.append(0x61)  # PUSH2
        self.fixups.append((len(self.code), name))
        self.code.extend(b"\x00\x00")

    def push(self, val, width=None):
        assert 0 <= val < (1 << 256), f"out of range: {val}"
        if width is None:
            if val == 0:
                self.code.append(OP["PUSH0"])
                return
            width = (val.bit_length() + 7) // 8
        assert 1 <= width <= 32, f"invalid push width {width}"
        self.code.append(0x5F + width)
        self.code.extend(val.to_bytes(width, "big"))

    def finalize(self):
        for pos, name in self.fixups:
            target = self.labels[name]
            assert target < 0x10000, f"label {name} at {target} exceeds PUSH2"
            self.code[pos:pos + 2] = target.to_bytes(2, "big")
        return bytes(self.code)


def emit_fors_tree_step(a: Asm, level: int, mem_addr: int, bit_dup_std: int, is_last: bool = False):
    """One FORS Merkle step using constant-address MLOAD + conditional SWAP1 + two MSTOREs.

    Entry: [..., l, node]
    Exit:  [..., l', new_node] (if not is_last)
           [..., new_node]     (if is_last)
    `bit_dup_std` is the DUPn index of BIT191 when stack is [..., l', node, sib].
    """
    no_swap = a.uid("ns")
    a.op("SWAP1")                                    # [..., node, l]
    a.push(1); a.op("SHR")                           # [..., node, l']
    a.op("DUP1"); a.push(level << 224); a.op("OR"); a.push(0x28); a.op("MSTORE")

    if is_last:
        # Stack: [..., node, l'] -> BIT191 is at bit_dup_std - 1
        a.op(f"DUP{bit_dup_std - 1}", "AND")         # [..., node, bit] (consumes l'!)
        a.push(mem_addr); a.op("MLOAD")              # [..., node, bit, sib]
        a.op("SWAP1")                                # [..., node, sib, bit]
        a.push_label(no_swap); a.op("JUMPI")
        a.op("SWAP1")
        a.label(no_swap)
        a.push(0x30); a.op("MSTORE")
        a.push(0x40); a.op("MSTORE")
        a.push(0x50); a.op("PUSH0", "KECCAK256")     # [..., root]
        return

    a.op("SWAP1")                                    # [..., l', node]
    a.push(mem_addr); a.op("MLOAD")                  # [..., l', node, sib]
    a.op("DUP3", f"DUP{bit_dup_std + 1}", "AND")     # [..., l', node, sib, bit]
    a.push_label(no_swap); a.op("JUMPI")
    a.op("SWAP1")
    a.label(no_swap)
    a.push(0x30); a.op("MSTORE")
    a.push(0x40); a.op("MSTORE")
    a.push(0x50); a.op("PUSH0", "KECCAK256")         # [..., l', new_node]


def emit_ht_tree_step(a: Asm, level: int, mem_addr: int, bit_dup_std: int, is_last: bool = False):
    """One Hypertree Merkle step using constant-address MLOAD + conditional SWAP1 + two MSTOREs.

    Entry: [..., l, node]
    Exit:  [..., l', new_node] (if not is_last)
           [..., new_node]     (if is_last; leaf >> height == 0 so l is consumed without shifting)
    `bit_dup_std` is the DUPn index of BIT191 when stack is [..., l', node, sib].
    """
    no_swap = a.uid("htns")
    if is_last:
        # Entry: [..., l, node]; leaf >> height == 0, bit (height-1) is at bit 192 of l.
        a.op("SWAP1")                                # [..., node, l]
        a.push(level << 224); a.push(0x28); a.op("MSTORE")
        a.push(BIT192); a.op("AND")                  # [..., node, bit] (consumes l!)
        a.push(mem_addr); a.op("MLOAD")              # [..., node, bit, sib]
        a.op("SWAP1")                                # [..., node, sib, bit]
        a.push_label(no_swap); a.op("JUMPI")
        a.op("SWAP1")
        a.label(no_swap)
        a.push(0x30); a.op("MSTORE")
        a.push(0x40); a.op("MSTORE")
        a.push(0x50); a.op("PUSH0", "KECCAK256")     # [..., new_node]
        return

    a.op("SWAP1")                                    # [..., node, l]
    a.push(1); a.op("SHR")                           # [..., node, l']
    a.op("DUP1"); a.push(level << 224); a.op("OR"); a.push(0x28); a.op("MSTORE")
    a.op("SWAP1")                                    # [..., l', node]
    a.push(mem_addr); a.op("MLOAD")                  # [..., l', node, sib]
    a.op("DUP3", f"DUP{bit_dup_std + 1}", "AND")     # [..., l', node, sib, bit]
    a.push_label(no_swap); a.op("JUMPI")
    a.op("SWAP1")
    a.label(no_swap)
    a.push(0x30); a.op("MSTORE")
    a.push(0x40); a.op("MSTORE")
    a.push(0x50); a.op("PUSH0", "KECCAK256")         # [..., l', new_node]


def emit_digit_sum_check(a: Asm):
    """Consume `digits` check; jump to `fail_ret` unless radix-4 digit sum == 128.

    Entry: [..., digits] -> Exit: [..., digits] (preserved on TOS).
    """
    a.op("DUP1")
    a.op("DUP1"); a.push(0x33333333333333333333333333333333); a.op("AND")
    a.op("SWAP1"); a.push(2); a.op("SHR"); a.push(0x33333333333333333333333333333333); a.op("AND")
    a.op("ADD")
    a.op("DUP1"); a.push(4); a.op("SHR"); a.op("ADD")
    a.push(0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F); a.op("AND")
    a.push(0x01010101010101010101010101010101); a.op("MUL")
    a.push(16); a.op("BYTE")
    a.push(128); a.op("EQ", "ISZERO"); a.push_label("fail_ret"); a.op("JUMPI")


def emit_chains_fn(a: Asm):
    """Subroutine `chains_fn`: walk all 64 WOTS+C chains using 64-byte computed-JUMP fallthrough.

    Entry stack: [..., ret_pc, digits6]  (where digits6 = digits << 6)
    Exit stack:  [...]                   (returns to ret_pc)
    Preconditions:
      - mem[0x00..0x0f] == PK.seed
      - mem[0x10..0x27] == WOTS+C key upper 24 bytes
      - mem[0x4c4..0x8c3] == 1024-byte WOTS+C opening (preceded by 4-byte counter at 0x4c0)
    Postcondition:
      - mem[0xb0..0x4af] == 64 * 16-byte WOTS+C chain ends
    """
    a.label("chains_fn")
    for i in range(64):
        shift = 126 - 2 * i
        a.push(0x4C4 + 16 * i); a.op("MLOAD")        # [ret_pc, digits6, v]
        a.op("DUP2")
        if shift > 0:
            a.push(shift); a.op("SHR")
        a.push(0xC0); a.op("AND")                    # [ret_pc, digits6, v, d*64]
        a.push_label(f"c_{i}_s0")
        a.op("ADD", "JUMP")

        for step in range(3):
            start_pc = a.pc()
            a.label(f"c_{i}_s{step}")
            c_val = (i << 224) | (step << 192)
            a.push(c_val)
            used_so_far = a.pc() - start_pc
            total_imm = 64 - used_so_far - 7
            assert 3 <= total_imm <= 96, f"chain {i} step {step}: total_imm={total_imm}"
            w1 = min(32, total_imm - 2)
            w2 = min(32, total_imm - w1 - 1)
            w3 = total_imm - w1 - w2
            a.push(0x28, width=w1); a.op("MSTORE")
            a.push(0x30, width=w2); a.op("MSTORE")
            a.push(0x40, width=w3); a.op("PUSH0", "KECCAK256")
            assert a.pc() - start_pc == 64, f"chain {i} step {step}: len={a.pc() - start_pc}"

        a.label(f"c_{i}_done")
        assert a.labels[f"c_{i}_done"] - a.labels[f"c_{i}_s0"] == 192
        a.push(0xB0 + 16 * i); a.op("MSTORE")

    a.op("POP", "JUMP")


def build_runtime_bytecode() -> bytes:
    a = Asm()

    # === Entry & selector dispatch ===
    a.op("CALLVALUE"); a.push_label("rev"); a.op("JUMPI")
    a.push(4); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.op("PUSH0", "CALLDATALOAD"); a.push(224); a.op("SHR")  # [sel]
    a.op("DUP1"); a.push(0xDE12C640); a.op("EQ"); a.push_label("entry_4337"); a.op("JUMPI")
    a.op("DUP1"); a.push(0x024AD318); a.op("EQ"); a.push_label("entry_7913"); a.op("JUMPI")
    a.push(0x4E16AE85); a.op("EQ", "ISZERO"); a.push_label("rev"); a.op("JUMPI")
    a.push(7740); a.op("PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    # --- ILeanSphincsVerifier.verify(bytes32 publicKey, bytes32 digest, bytes calldata signature) ---
    a.label("entry_4337")
    a.op("POP")
    a.push(100); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.push(0x44); a.op("CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.push(36); a.op("ADD")
    a.op("DUP1"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.op("SWAP1"); a.push(4); a.op("ADD", "CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.op("DUP3", "ADD"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.push(7740); a.op("EQ", "ISZERO"); a.push_label("ret_false_bool"); a.op("JUMPI")
    a.push(0x04); a.op("CALLDATALOAD")               # [sig, pk]
    a.op("DUP1"); a.push(LO128); a.op("AND"); a.push(PACKED_SLOT); a.op("MSTORE")
    a.push(0x24); a.op("CALLDATALOAD")               # [sig, pk, digest]
    a.push_label("verify_core"); a.op("JUMP")

    a.label("ret_false_bool")
    a.op("PUSH0", "PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    a.label("ret_false_7913")
    a.push(ERC7913_INVALID_WORD); a.op("PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    a.label("rev")
    a.op("PUSH0", "PUSH0", "REVERT")

    # --- IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata signature) ---
    a.label("entry_7913")
    a.op("POP")
    a.push(100); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.push(0x04); a.op("CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.push(36); a.op("ADD")
    a.op("DUP1"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.op("SWAP1"); a.push(4); a.op("ADD", "CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.op("DUP3", "ADD"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.push(0x44); a.op("CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.push(36); a.op("ADD")
    a.op("DUP1"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.op("SWAP1"); a.push(4); a.op("ADD", "CALLDATALOAD")
    a.push(U64_MAX); a.op("DUP2", "GT"); a.push_label("rev"); a.op("JUMPI")
    a.op("DUP1"); a.op("DUP3", "ADD"); a.op("CALLDATASIZE", "LT"); a.push_label("rev"); a.op("JUMPI")
    a.push(7740); a.op("XOR")
    a.op("SWAP1", "SWAP2")
    a.push(32); a.op("XOR", "OR")
    a.push_label("ret_false_7913"); a.op("JUMPI")
    a.op("SWAP1", "CALLDATALOAD")                    # [sig, pk]
    a.op("DUP1"); a.push(LO128); a.op("AND")
    a.push(ERC7913_INVALID_WORD); a.op("OR"); a.push(PACKED_SLOT); a.op("MSTORE")
    a.push(0x24); a.op("CALLDATALOAD")               # [sig, pk, digest]

    # === Verification Core ===
    # Entry stack: [sig, pk, digest]
    a.label("verify_core")
    a.op("DUP3", "CALLDATALOAD", "PUSH0", "MSTORE")  # mem[0x00..0x0f] = R
    a.op("DUP2"); a.push(0x10); a.op("MSTORE")       # mem[0x10..0x2f] = pk
    a.push(0x30); a.op("MSTORE")                     # mem[0x30..0x4f] = digest -> [sig, pk]
    a.op("PUSH0"); a.push(0x50); a.op("MSTORE")
    a.push(84); a.op("PUSH0", "KECCAK256")           # [sig, pk, first]
    a.push(1 << 224); a.push(0x50); a.op("MSTORE")
    a.push(84); a.op("PUSH0", "KECCAK256")           # [sig, pk, first, second]
    a.push(240); a.op("SHR")
    a.op("DUP2"); a.push(16); a.op("SHL", "OR")
    a.push(0x3FFFFFF); a.op("AND")                   # [sig, pk, first, index]
    a.op("SWAP2")                                    # [sig, index, first, pk]
    a.op("DUP1", "PUSH0", "MSTORE")
    a.push(0x80); a.op("MSTORE")                     # [sig, index, first]

    # Pin BIT191 at bottom of stack: [BIT191, sig, index, first]
    a.push(BIT191)                                   # [sig, index, first, BIT191]
    a.op("SWAP3")                                    # [BIT191, index, first, sig]
    a.op("SWAP1")                                    # [BIT191, index, sig, first]
    a.op("SWAP2")                                    # [BIT191, first, sig, index]
    a.op("SWAP1")                                    # [BIT191, first, index, sig]
    a.op("SWAP2")                                    # [BIT191, sig, index, first]

    # === FORS: 24 trees of height 10 (12x unrolled, 2 iterations) ===
    a.op("DUP2"); a.push(8); a.op("SHR"); a.push(128); a.op("SHL")
    a.op("DUP3"); a.push(255); a.op("AND"); a.push(64); a.op("SHL", "OR")
    a.push(3 << 96); a.op("OR")
    a.op("DUP1"); a.push(0x10); a.op("MSTORE")
    a.push(7 << 96); a.op("XOR"); a.push(0x90); a.op("MSTORE")

    # Loop setup: [BIT191, sig, index, dst, treeBase, first, opening]
    a.push(0xB0); a.op("SWAP1")                      # [BIT191, sig, index, dst, first]
    a.op("PUSH0"); a.op("SWAP1")                     # [BIT191, sig, index, dst, treeBase, first]
    a.op("DUP5"); a.push(16); a.op("ADD")            # [BIT191, sig, index, dst, treeBase, first, opening]

    a.label("fors_loop")
    # Bulk-copy 8 FORS trees (1408 bytes) into FORS_BUF so all 88 leaf/sibling loads use constant MLOAD!
    a.push(176 * FORS_UNROLL); a.op("DUP2"); a.push(FORS_BUF); a.op("CALLDATACOPY")
    for k in range(FORS_UNROLL):
        # Stack: [BIT191, sig, index, dst, treeBase, first, opening]
        # Extract 10-bit leaf index k from `first` without mutating `first` per tree!
        a.op("DUP2")                                 # [..., first, opening, first]
        if k == 0:
            a.push(246); a.op("SHR"); a.push(192); a.op("SHL")
        else:
            shift = 54 - 10 * k
            if shift > 0:
                a.push(shift); a.op("SHR")
            elif shift < 0:
                a.push(-shift); a.op("SHL")
            a.push(LEAF_MASK_192); a.op("AND")
        a.op("DUP4")                                 # treeBase
        if k > 0:
            a.push(k << 202); a.op("ADD")
        a.op("OR")                                   # [..., first, opening, l]
        # Leaf hash (level 0)
        a.op("DUP1"); a.push(0x28); a.op("MSTORE")
        a.push(FORS_BUF + 176 * k); a.op("MLOAD"); a.push(0x30); a.op("MSTORE")
        a.push(0x40); a.op("PUSH0", "KECCAK256")     # [BIT191, sig, index, dst, treeBase, first, opening, l, node]
        # 10 levels (when [BIT191, sig, index, dst, treeBase, first, opening, l', node, sib] -> BIT191 is DUP10!)
        for level in range(1, 11):
            emit_fors_tree_step(a, level, FORS_BUF + 176 * k + 16 * level, bit_dup_std=10, is_last=(level == 10))
        # Stack: [BIT191, sig, index, dst, treeBase, first, opening, root]
        a.op("DUP5")                                 # dst
        if k > 0:
            a.push(16 * k); a.op("ADD")
        a.op("MSTORE")                               # [BIT191, sig, index, dst, treeBase, first, opening]

    # Advance loop vars ONCE per 12 trees: opening += 176*12, first <<= 120, treeBase += 12<<202, dst += 16*12
    a.push(176 * FORS_UNROLL); a.op("ADD")           # opening'
    a.op("SWAP1"); a.push(10 * FORS_UNROLL); a.op("SHL"); a.op("SWAP1")    # first'
    a.op("SWAP2"); a.push(FORS_UNROLL << 202); a.op("ADD"); a.op("SWAP2")  # treeBase'
    a.op("SWAP3"); a.push(16 * FORS_UNROLL); a.op("ADD")                   # [..., opening', treeBase', first', dst']
    a.push(0x230); a.op("DUP2", "LT")                # [..., opening', treeBase', first', dst', cond]
    a.op("SWAP1", "SWAP4", "SWAP1")                  # [..., dst', treeBase', first', opening', cond]
    a.push_label("fors_loop"); a.op("JUMPI")

    # Pop loop locals: [BIT191, sig, index, dst, treeBase, first, opening] -> [BIT191, sig, index]
    a.op("POP", "POP", "POP", "POP")
    a.push(432); a.push(0x80); a.op("KECCAK256")     # [BIT191, sig, index, node]

    # === Three Hypertree layers (heights 8, 8, 10) ===
    offset = 4240
    for layer, height in enumerate((8, 8, 10)):
        layer_bytes = 4 + 1024 + 16 * height
        # Entry stack: [BIT191, sig, index, node]
        # Bulk copy entire layer (counter || 1024B WOTS+C opening || HT auth path) to 0x4c0!
        a.push(layer_bytes); a.op("DUP4"); a.push(offset); a.op("ADD"); a.push(0x4C0); a.op("CALLDATACOPY")

        a.op("DUP2"); a.push((1 << height) - 1); a.op("AND")       # [..., sig, index, node, leaf]
        a.op("DUP3"); a.push(height); a.op("SHR"); a.push(128); a.op("SHL")
        if layer > 0:
            a.push(layer << 224); a.op("OR")                       # [..., sig, index, node, leaf, treeAdrs]
        a.op("DUP2"); a.push(64); a.op("SHL"); a.op("DUP2", "OR")  # [..., sig, index, node, leaf, treeAdrs, key]
        # Encoding hash: mem[0x10] = key|(7<<96), mem[0x30] = node, mem[0x40] = counter from mload(0x4c0)
        a.op("DUP1"); a.push(7 << 96); a.op("OR"); a.push(0x10); a.op("MSTORE")
        a.op("SWAP3"); a.push(0x30); a.op("MSTORE")                # [BIT191, sig, index, key, leaf, treeAdrs]
        a.push(0x4C0); a.op("MLOAD"); a.push(0x40); a.op("MSTORE")
        a.push(68); a.op("PUSH0", "KECCAK256"); a.push(128); a.op("SHR")  # [..., key, leaf, treeAdrs, digits]
        emit_digit_sum_check(a)

        # WOTS+C chains
        a.op("DUP4"); a.push(0x10); a.op("MSTORE")                 # hoist key upper 24 bytes
        a.push(6); a.op("SHL")                                     # digits6
        a.push_label(f"ht_{layer}_after_chains")
        a.op("SWAP1")
        a.push_label("chains_fn"); a.op("JUMP")

        a.label(f"ht_{layer}_after_chains")
        # Stack: [BIT191, sig, index, key, leaf, treeAdrs]
        a.op("SWAP2"); a.push(1 << 96); a.op("OR"); a.push(0x90); a.op("MSTORE")  # [BIT191, sig, index, treeAdrs, leaf]
        a.op("SWAP1"); a.push(2 << 96); a.op("OR"); a.push(0x10); a.op("MSTORE")  # [BIT191, sig, index, leaf]
        a.push(192); a.op("SHL")                                   # [BIT191, sig, index, l]
        if layer < 2:
            a.op("SWAP1"); a.push(height); a.op("SHR"); a.op("SWAP1")  # [BIT191, sig, index', l]
        else:
            a.op("SWAP1", "POP")                                   # [BIT191, sig, l]
        a.push(1072); a.push(0x80); a.op("KECCAK256")              # [BIT191, sig, (index',)? l, node]

        # Auth path: siblings live at 0x8c4 + 16*(level - 1) in memory!
        # When stack is [BIT191, sig, (index',)? l', node, sib]:
        #   layer < 2 -> 6 items -> BIT191 is DUP6
        #   layer == 2 -> 5 items -> BIT191 is DUP5
        bit_dup = 6 if layer < 2 else 5
        for level in range(1, height + 1):
            emit_ht_tree_step(a, level, 0x8C4 + 16 * (level - 1), bit_dup_std=bit_dup, is_last=(level == height))

        # Exit stack:
        #   layer < 2: [BIT191, sig, index', node] (exact entry stack for next layer!)
        #   layer == 2: [BIT191, sig, node]
        offset += layer_bytes

    assert offset == 7740

    # === Final root comparison & return ===
    # Stack: [BIT191, sig, node]
    a.push(128); a.op("SHR")                         # [BIT191, sig, node>>128]
    a.push(PACKED_SLOT); a.op("MLOAD")               # [BIT191, sig, node>>128, packed]
    a.op("DUP1"); a.push(LO128); a.op("AND")         # [BIT191, sig, node>>128, packed, pk_root]
    a.op("SWAP1", "SWAP2", "EQ")                     # [BIT191, sig, packed, ok]
    a.push_label("ret_ok"); a.op("JUMPI")

    a.label("fail_ret")
    a.push(PACKED_SLOT); a.op("MLOAD")
    a.push(ERC7913_INVALID_WORD); a.op("AND")
    a.op("PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    a.label("ret_ok")
    a.push(224); a.op("SHR")
    a.push_label("ret_ok_7913"); a.op("JUMPI")
    a.push(1); a.op("PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    a.label("ret_ok_7913")
    a.push(ERC7913_MAGIC_WORD); a.op("PUSH0", "MSTORE"); a.push(0x20); a.op("PUSH0", "RETURN")

    # === Subroutine: WOTS+C chains ===
    emit_chains_fn(a)

    runtime = a.finalize()
    assert len(runtime) <= 24576, f"runtime bytecode {len(runtime)} exceeds EIP-170 limit 24576"
    return runtime


def generate() -> str:
    runtime = build_runtime_bytecode()
    hex_str = runtime.hex()
    chunks = [f'hex"{hex_str[i:i + 120]}"' for i in range(0, len(hex_str), 120)]
    joined = chunks[0] + "\n" + "\n".join(f"            {c}" for c in chunks[1:])
    return f'''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {{IERC7913SignatureVerifier}} from "openzeppelin-contracts/contracts/interfaces/IERC7913.sol";
import {{ILeanSphincsVerifier}} from "src/interfaces/ILeanSphincsVerifier.sol";

/// @notice Hand-assembled EVM bytecode verifier for the leanVM Keccak-256 leanSPHINCS profile.
/// Implements both `ILeanSphincsVerifier` and `IERC7913SignatureVerifier` natively over a single
/// verification core ({len(runtime)} runtime bytes).
/// @dev Generated by test/formal/generate_lean_sphincs_unrolled.py. Do not edit.
contract LeanSphincsVerifierUnrolled is ILeanSphincsVerifier, IERC7913SignatureVerifier {{
    uint256 public constant SIGNATURE_BYTES = 7740;

    constructor() {{
        bytes memory runtime = {joined};
        assembly ("memory-safe") {{
            return(add(runtime, 0x20), mload(runtime))
        }}
    }}

    /// @inheritdoc ILeanSphincsVerifier
    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {{
        revert();
    }}

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {{
        revert();
    }}
}}
'''


if __name__ == "__main__":
    print(generate(), end="")
