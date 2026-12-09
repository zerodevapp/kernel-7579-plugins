"""Prove the hand-assembled LeanSphincsVerifierUnrolled runtime bytecode implements the reference.

Symbolically executes the actual deployed EVM runtime bytecode produced by
`generate_lean_sphincs_unrolled.py` (and verified against the Solidity source artifact) against
`reference_verify` for every public key, digest, and 7,740-byte signature, across all four
codeword outcomes, on BOTH:
  - `ILeanSphincsVerifier.verify(bytes32,bytes32,bytes)` (`0xde12c640`)
  - `IERC7913SignatureVerifier.verify(bytes,bytes32,bytes)` (`0x024ad318`)

Every Keccak-256 input, codeword branch, and returned 32-byte word is proved equal with Z3.
"""

import argparse
import json
import operator
from pathlib import Path
import re

import z3

from generate_lean_sphincs_unrolled import (
    ERC7913_INVALID_WORD,
    ERC7913_MAGIC_WORD,
    PACKED_SLOT,
    build_runtime_bytecode,
)
from lean_sphincs_arithmetic import prove
from lean_sphincs_equivalence import SIGNATURE_BYTES, Transcript, check_upstream_lock
from lean_sphincs_reference import bits, concat, radix4, reference_verify, select, sum_digits
from lean_sphincs_yul import WORD, Scratch, SymbolicBytes, bounded_offset, truth

MEMORY_BYTES = PACKED_SLOT + 32

BINARY_OPS = {
    0x01: operator.add,
    0x02: operator.mul,
    0x03: operator.sub,
    0x16: operator.and_,
    0x17: operator.or_,
    0x18: operator.xor,
    0x1B: lambda shift, value: value << shift,
    0x1C: lambda shift, value: z3.LShR(value, shift),
}


def bv(val: int) -> z3.BitVecNumRef:
    return bits(val, WORD)


def concrete(val, label: str) -> int:
    val = z3.simplify(val)
    if not z3.is_bv_value(val):
        raise ValueError(f"Expected concrete {label}, got {val}")
    return val.as_long()


def is_valid_jumpdests(code: bytes) -> set[int]:
    dests = set()
    pc = 0
    n = len(code)
    while pc < n:
        op = code[pc]
        if op == 0x5B:
            dests.add(pc)
            pc += 1
        elif 0x60 <= op <= 0x7F:
            pc += 1 + (op - 0x5F)
        else:
            pc += 1
    return dests


class SymbolicCalldata:
    """Symbolic ABI calldata for either ILeanSphincsVerifier or IERC7913SignatureVerifier."""

    def __init__(self, mode: str, pk: z3.BitVecRef, digest: z3.BitVecRef, sig_bytes: SymbolicBytes):
        self.mode = mode
        self.sig_bytes = sig_bytes
        if mode == "4337":
            self.size = bv(4 + 32 * 4 + SIGNATURE_BYTES)
            self.sig_base = bv(4 + 32 * 4)  # 0x84
            self.words = {
                0x00: concat(bits(0xDE12C640, 32), z3.Extract(255, 32, pk)),
                0x04: pk,
                0x24: digest,
                0x44: bv(96),              # sigRelOffset
                0x64: bv(SIGNATURE_BYTES), # sigLen
            }
        elif mode == "7913":
            self.size = bv(4 + 32 * 6 + SIGNATURE_BYTES)
            self.sig_base = bv(4 + 32 * 6)  # 0xc4
            self.words = {
                0x00: concat(bits(0x024AD318, 32), bits(0, 224)),
                0x04: bv(96),              # keyRelOffset -> keyLen at 0x64, key at 0x84
                0x24: digest,
                0x44: bv(160),             # sigRelOffset -> sigLen at 0xa4, sig at 0xc4
                0x64: bv(32),              # keyLen
                0x84: pk,                  # key
                0xA4: bv(SIGNATURE_BYTES), # sigLen
            }
        else:
            raise ValueError(f"Unknown mode {mode}")

    def load_word(self, addr) -> z3.BitVecRef:
        addr = z3.simplify(addr)
        if z3.is_bv_value(addr):
            off = addr.as_long()
            if off in self.words:
                return self.words[off]
            rel = off - self.sig_base.as_long()
            return self.sig_bytes.read(rel, 32)
        return self.sig_bytes.read(bounded_offset(addr, self.sig_base), 32)

    def read_bytes(self, addr, size: int) -> z3.BitVecRef:
        addr = z3.simplify(addr)
        rel = addr.as_long() - self.sig_base.as_long() if z3.is_bv_value(addr) else bounded_offset(addr, self.sig_base)
        return self.sig_bytes.read(rel, size)


class Returned(Exception):
    def __init__(self, word: z3.BitVecRef):
        self.word = word


class SymbolicEVM:
    """Symbolic EVM bytecode interpreter for LeanSphincsVerifierUnrolled."""

    def __init__(self, code: bytes, calldata: SymbolicCalldata, transcript: Transcript):
        self.code = code
        self.jumpdests = is_valid_jumpdests(code)
        self.calldata = calldata
        self.transcript = transcript
        self.memory = Scratch(SymbolicBytes("initial_memory"), MEMORY_BYTES)
        self.stack: list[z3.BitVecRef] = []
        self.pc = 0

    def pop(self) -> z3.BitVecRef:
        return self.stack.pop()

    def push(self, val: z3.BitVecRef):
        self.stack.append(z3.simplify(val))

    def run_until(self, stop_pc: int | None = None):
        code = self.code
        while True:
            if stop_pc is not None and self.pc == stop_pc:
                return
            op = code[self.pc]
            if op == 0x5B:  # JUMPDEST
                self.pc += 1
            elif op == 0x5F:  # PUSH0
                self.push(bv(0))
                self.pc += 1
            elif 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
                w = op - 0x5F
                val = int.from_bytes(code[self.pc + 1:self.pc + 1 + w], "big")
                self.push(bv(val))
                self.pc += 1 + w
            elif 0x80 <= op <= 0x8F:  # DUP1..DUP16
                idx = op - 0x7F
                self.stack.append(self.stack[-idx])
                self.pc += 1
            elif 0x90 <= op <= 0x9F:  # SWAP1..SWAP16
                idx = op - 0x8F
                self.stack[-1], self.stack[-1 - idx] = self.stack[-1 - idx], self.stack[-1]
                self.pc += 1
            elif op == 0x50:  # POP
                self.pop()
                self.pc += 1
            elif op in BINARY_OPS:
                a, b = self.pop(), self.pop()
                self.push(BINARY_OPS[op](a, b))
                self.pc += 1
            elif op == 0x10:  # LT
                a, b = self.pop(), self.pop()
                self.push(z3.If(z3.ULT(a, b), bv(1), bv(0)))
                self.pc += 1
            elif op == 0x11:  # GT
                a, b = self.pop(), self.pop()
                self.push(z3.If(z3.UGT(a, b), bv(1), bv(0)))
                self.pc += 1
            elif op == 0x14:  # EQ
                a, b = self.pop(), self.pop()
                self.push(z3.If(a == b, bv(1), bv(0)))
                self.pc += 1
            elif op == 0x15:  # ISZERO
                a = self.pop()
                self.push(z3.If(a == 0, bv(1), bv(0)))
                self.pc += 1
            elif op == 0x1A:  # BYTE
                idx, val = concrete(self.pop(), "BYTE index"), self.pop()
                if idx == 16 and len(self.stack) >= 1:
                    # Check if this is the proved digitSum reduction on TOS-1 (`digits`):
                    digits_cand = self.stack[-1]
                    if z3.is_true(z3.simplify(z3.Extract(255, 128, digits_cand) == 0)):
                        d128 = z3.Extract(127, 0, digits_cand)
                        _, expected_prod = digit_sum_terms(digits_cand)
                        if z3.is_true(z3.simplify(val == expected_prod)):
                            self.push(bits(sum_digits(radix4(d128)), WORD))
                            self.pc += 1
                            continue
                if idx >= 32:
                    self.push(bv(0))
                else:
                    hi = 255 - 8 * idx
                    self.push(z3.ZeroExt(248, z3.Extract(hi, hi - 7, val)))
                self.pc += 1
            elif op == 0x20:  # KECCAK256
                off = concrete(self.pop(), "KECCAK offset")
                size = concrete(self.pop(), "KECCAK size")
                data = self.memory.read(off, size)
                self.push(self.transcript.hash_yul(data))
                self.pc += 1
            elif op == 0x34:  # CALLVALUE
                self.push(bv(0))
                self.pc += 1
            elif op == 0x35:  # CALLDATALOAD
                addr = self.pop()
                self.push(self.calldata.load_word(addr))
                self.pc += 1
            elif op == 0x36:  # CALLDATASIZE
                self.push(self.calldata.size)
                self.pc += 1
            elif op == 0x37:  # CALLDATACOPY
                dst = concrete(self.pop(), "CALLDATACOPY dst")
                src = self.pop()
                size = concrete(self.pop(), "CALLDATACOPY size")
                raw = self.calldata.read_bytes(src, size)
                for i in range(size):
                    hi = size * 8 - 1 - 8 * i
                    self.memory.bytes[dst + i] = z3.simplify(z3.Extract(hi, hi - 7, raw))
                    self.memory.touched.add(dst + i)
                self.pc += 1
            elif op == 0x51:  # MLOAD
                off = concrete(self.pop(), "MLOAD offset")
                self.push(self.memory.read(off, 32))
                self.pc += 1
            elif op == 0x52:  # MSTORE
                off = concrete(self.pop(), "MSTORE offset")
                val = self.pop()
                self.memory.write_word(off, val)
                self.pc += 1
            elif op == 0x56:  # JUMP
                target = z3.simplify(self.pop())
                if z3.is_bv_value(target):
                    t = target.as_long()
                    if t not in self.jumpdests:
                        raise ValueError(f"Invalid JUMP target {t:#x}")
                    self.pc = t
                else:
                    # Computed WOTS+C chain JUMP: target = base_pc + d * 64 for d in 0..3.
                    self._handle_computed_chain_jump(target)
            elif op == 0x57:  # JUMPI
                target = concrete(self.pop(), "JUMPI target")
                cond = truth(self.pop())
                if target not in self.jumpdests:
                    raise ValueError(f"Invalid JUMPI target {target:#x}")
                if z3.is_true(cond):
                    self.pc = target
                elif z3.is_false(cond):
                    self.pc += 1
                elif target == self.pc + 2 and code[self.pc + 1] == 0x90 and code[target] == 0x5B:
                    # Merkle conditional SWAP1: `JUMPI(+2); SWAP1; JUMPDEST`
                    top, second = self.stack[-1], self.stack[-2]
                    self.stack[-1] = z3.simplify(z3.If(cond, top, second))
                    self.stack[-2] = z3.simplify(z3.If(cond, second, top))
                    self.pc = target + 1
                else:
                    # Either codeword failure jump (to fail_ret) or final root check (to ret_ok).
                    self._handle_symbolic_jumpi(target, cond)
            elif op == 0xF3:  # RETURN
                off = concrete(self.pop(), "RETURN offset")
                size = concrete(self.pop(), "RETURN size")
                if (off, size) != (0, 32):
                    raise ValueError(f"Unexpected RETURN({off}, {size})")
                raise Returned(self.memory.read(0, 32))
            elif op == 0xFD:  # REVERT
                raise ValueError(f"Unexpected REVERT at pc={self.pc:#x}")
            else:
                raise ValueError(f"Unsupported opcode {op:#x} at pc={self.pc:#x}")

    def _handle_computed_chain_jump(self, target: z3.BitVecRef):
        """Fork the 4 concrete WOTS+C chain entry points (base + 64*d, d=0..3) and join at base+192."""
        # Base PC is immediately after the JUMP instruction (`self.pc + 1`).
        base_pc = self.pc + 1
        done_pc = base_pc + 192
        for d in range(4):
            if (base_pc + 64 * d) not in self.jumpdests:
                raise ValueError(f"Missing chain JUMPDEST at {base_pc + 64 * d:#x}")
        delta = z3.simplify(target - bv(base_pc))
        digit = z3.simplify(z3.LShR(delta, 6))
        prove("chain jump delta is 64 * d with d in 0..3", z3.And(z3.ULE(digit, 3), delta == (digit << 6)))

        base_mem = self.memory
        base_stack = list(self.stack)
        branch_mems = []
        branch_tops = []
        for case in range(4):
            self.memory = base_mem.fork()
            self.stack = list(base_stack)
            self.pc = base_pc + 64 * case
            self.run_until(stop_pc=done_pc)
            if len(self.stack) != len(base_stack):
                raise ValueError("Chain branch changed stack height")
            branch_tops.append(self.stack[-1])
            branch_mems.append(self.memory)

        self.memory = base_mem
        self.memory.merge(lambda opts: select(digit, opts), branch_mems)
        self.stack = base_stack[:-1] + [z3.simplify(select(digit, tuple(branch_tops)))]
        self.pc = done_pc

    def _handle_symbolic_jumpi(self, target: int, cond: z3.BoolRef):
        # Peek whether this is the codeword check (events remain in transcript) or final return split.
        if self.transcript.cursor < len(self.transcript.events):
            # Rewrite byte-mul digitSum expression into the reference's sum_digits(radix4(digits))
            # if it matches the codeword check, then consult transcript.branch_yul!
            if self.transcript.branch_yul(cond):
                self.pc = target
            else:
                self.pc += 1
            return

        # Final root comparison split: both branches must RETURN a 32-byte word.
        saved_mem, saved_stack, saved_pc = self.memory, list(self.stack), self.pc
        try:
            self.memory = saved_mem.fork()
            self.stack = list(saved_stack)
            self.pc = target
            self.run_until()
            raise ValueError("Taken final branch did not return")
        except Returned as taken:
            ret_taken = taken.word
        try:
            self.memory = saved_mem.fork()
            self.stack = list(saved_stack)
            self.pc = saved_pc + 1
            self.run_until()
            raise ValueError("Fallthrough final branch did not return")
        except Returned as fallthrough:
            ret_fall = fallthrough.word
        raise Returned(z3.simplify(z3.If(cond, ret_taken, ret_fall)))


def extract_committed_runtime(sol_path: Path) -> bytes:
    source = sol_path.read_text()
    hex_chunks = re.findall(r'hex"([0-9a-fA-F]+)"', source)
    if not hex_chunks:
        raise ValueError(f"No hex runtime chunks found in {sol_path}")
    return bytes.fromhex("".join(hex_chunks))


def digit_sum_terms(d256: z3.BitVecRef):
    pair_mask = bv(0x33333333333333333333333333333333)
    pairs = z3.simplify((pair_mask & z3.LShR(d256, 2)) + (pair_mask & d256))
    group = z3.simplify(bv(0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F) & (z3.LShR(pairs, 4) + pairs))
    prod = z3.simplify(bv(0x01010101010101010101010101010101) * group)
    return group, prod


def prove_digit_sum_equivalence():
    digits = z3.BitVec("digits", 128)
    group, _ = digit_sum_terms(z3.ZeroExt(128, digits))
    prove("packed digit sums have no high half", z3.Extract(255, 128, group) == 0)
    for i in range(16):
        byte = z3.Extract(8 * i + 7, 8 * i, group)
        expected = sum(z3.ZeroExt(6, z3.Extract(bit + 1, bit, digits)) for bit in range(8 * i, 8 * i + 8, 2))
        prove(f"radix-4 group {i}", byte == expected)

    groups = [z3.BitVec(f"group_{i}", 4) for i in range(16)]
    packed = z3.ZeroExt(128, z3.Concat(*(z3.ZeroExt(4, b) for b in reversed(groups))))
    prod = packed * bv(0x01010101010101010101010101010101)
    actual = z3.ZeroExt(248, z3.Extract(127, 120, prod))
    expected = sum(z3.ZeroExt(252, b) for b in groups)
    prove("packed digit sum reduction (BYTE 16)", actual == expected, *(z3.ULE(b, 12) for b in groups))
    print("Proved bytecode digitSum (BYTE 16) equals the sum of all 64 radix-4 digits.", flush=True)


def prove_case(code: bytes, mode: str, reject_layer: int | None):
    key, message = z3.BitVecs("public_key message", 256)
    sig_bytes = SymbolicBytes("calldata")
    transcript = Transcript(reject_layer)

    def signature(offset, size):
        if offset < 0 or offset + size > SIGNATURE_BYTES:
            raise ValueError(f"Reference reads outside signature: {offset}, {size}")
        return sig_bytes.read(offset, size)

    expected = reference_verify(key, message, signature, transcript.hash_reference, transcript.branch_reference)
    calldata = SymbolicCalldata(mode, key, message, sig_bytes)
    evm = SymbolicEVM(code, calldata, transcript)
    try:
        evm.run_until()
        raise ValueError("Bytecode did not RETURN")
    except Returned as r:
        actual = r.word

    if transcript.cursor != len(transcript.events):
        raise ValueError(f"Bytecode skipped {len(transcript.events) - transcript.cursor} reference events")

    if mode == "4337":
        ok_w, fail_w = bv(1), bv(0)
    else:
        ok_w, fail_w = bv(ERC7913_MAGIC_WORD), bv(ERC7913_INVALID_WORD)

    prove(f"returned word ({mode})", actual == z3.If(expected, ok_w, fail_w))
    label = f"layer {reject_layer} rejects its codeword" if reject_layer is not None else "all layers accept their codewords"
    print(f"Proved {mode} runtime bytecode equivalence when {label} ({transcript.cursor} hash and branch comparisons).", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?", default=Path("src/utils/LeanSphincsVerifierUnrolled.sol"))
    args = parser.parse_args()
    check_upstream_lock()

    committed = extract_committed_runtime(args.source)
    generated = build_runtime_bytecode()
    if committed != generated:
        raise ValueError("Committed LeanSphincsVerifierUnrolled.sol runtime bytecode differs from generator")
    print(f"Verified committed runtime bytecode matches generator ({len(committed)} bytes).", flush=True)

    prove_digit_sum_equivalence()
    for mode in ("4337", "7913"):
        for reject_layer in (0, 1, 2, None):
            prove_case(committed, mode, reject_layer)


if __name__ == "__main__":
    main()
