"""Symbolically execute the deployed verifier's EVM instructions against the reference."""

import argparse
from dataclasses import dataclass, field
from functools import lru_cache
import json
import operator
from pathlib import Path

import z3
from eth_hash.auto import keccak

from lean_sphincs_arithmetic import digit_sum_expressions, named, prove, prove_digit_sum
from lean_sphincs_equivalence import SIGNATURE_BYTES, Transcript, check_upstream_lock, verifier_assembly
from lean_sphincs_reference import bits, concat, high128, radix4, reference_verify, select, sum_digits
from lean_sphincs_yul import Scratch, SymbolicBytes, bounded_offset, truth


# Proof cut points in Foundry's 0.8.30 via-IR build. They guide which branches
# to join, while the machine checks the opcodes, destinations, and conditions.
NODE_ORDER_BRANCH = 0x010B
NODE_ORDER_JOIN = 0x010C
CODEWORD_BRANCH = 0x01EF
CHAIN_ENTRY = 0x0290
CHAIN_EXIT = 0x0299
ABI_BRANCHES = frozenset({0x000E, 0x0061, 0x0073, 0x007E, 0x0093, 0x009F, 0x04E6})

BINARY = {
    0x01: operator.add,
    0x02: operator.mul,
    0x03: operator.sub,
    0x16: operator.and_,
    0x17: operator.or_,
    0x1B: lambda shift, value: value << shift,
    0x1C: lambda shift, value: z3.LShR(value, shift),
}
COMPARE = {0x10: z3.ULT, 0x11: z3.UGT, 0x12: operator.lt, 0x14: operator.eq}


@lru_cache(maxsize=1024)
def word(value):
    return bits(value, 256)


def concrete(value, purpose):
    if not z3.is_bv_value(value):
        raise ValueError(f"Symbolic {purpose}: {value}")
    return value.as_long()


def reachable(predicate, assumptions):
    solver = z3.Solver()
    solver.set(timeout=10_000)
    solver.add(*assumptions, predicate)
    result = solver.check()
    if result == z3.unknown:
        raise ValueError(f"ABI branch satisfiability unknown: {solver.reason_unknown()}")
    return result == z3.sat


class Calldata:
    def __init__(self, length, signature, public_key, message):
        self.signature = signature
        self.size, head = z3.BitVecs("calldata_size signature_head", 256)
        self.start = head + 36
        selector_word = concat(bits(0xDE12C640, 32), z3.Extract(255, 32, public_key))
        self.headers = {0: selector_word, 4: public_key, 36: message, 68: head}
        self.length = length
        max_u64 = 2**64 - 1
        self.conditions = (
            z3.UGE(self.size, 100), z3.ULE(self.size, max_u64), z3.ULE(head, max_u64),
            z3.ULE(length, max_u64), z3.UGE(self.size, self.start + length),
        )

    def load_word(self, address):
        if z3.is_bv_value(address):
            return self.headers[concrete(address, "calldata address")]
        offset = bounded_offset(address, self.start)
        if offset == -32:
            return self.length
        # Treat bytes outside the signature as arbitrary. Zero filling past
        # CALLDATASIZE is one choice, so this also covers a truncated load.
        return self.signature.read(offset, 32)


class ZeroBytes:
    def read(self, _offset, size):
        return bits(0, size * 8)


def decode(code):
    instructions = {}
    pc = 0
    while pc < len(code):
        op = code[pc]
        width = op - 0x5F if 0x60 <= op <= 0x7F else 0
        end = pc + 1 + width
        immediate = int.from_bytes(code[pc + 1:end].ljust(width, b"\0"), "big")
        instructions[pc] = (op, immediate, end)
        pc = end
    return instructions


@dataclass
class State:
    pc: int = 0
    stack: list = field(default_factory=list)
    memory: Scratch = field(default_factory=lambda: Scratch(ZeroBytes(), limit=1312))

    def fork(self, pc):
        return State(pc, self.stack.copy(), self.memory.fork())


class VerifierBytecode:
    def __init__(self, code, calldata, transcript, digit_sum, assumptions):
        self.code = decode(code)
        self.calldata = calldata
        self.transcript = transcript
        self.digit_sum = digit_sum
        self.assumptions = calldata.conditions + assumptions
        self.steps = 0

    def jump_destination(self, value):
        destination = concrete(value, "jump destination")
        if self.code.get(destination, (None,))[0] != 0x5B:
            raise ValueError(f"Invalid JUMPDEST at {destination:#x}")
        return destination

    def split_chain(self, state):
        # Before the loop compares the second stack item to 3, substitute
        # every possible start. Rejoin at the checked fallthrough address.
        start = state.stack[-2]
        prove("bytecode WOTS+C chain start is in 0..3", z3.ULE(start, 3))
        branches = []
        for digit in range(4):
            branch = state.fork(CHAIN_ENTRY)
            branch.stack[-2] = word(digit)
            self.run(branch, stop=CHAIN_EXIT)
            branches.append(branch)
        state.stack = [select(start, options) for options in zip(*(b.stack for b in branches), strict=True)]
        state.memory.merge(lambda values: select(start, values), [b.memory for b in branches])
        state.pc = CHAIN_EXIT

    def choose_branch(self, state, pc, destination, condition):
        condition = truth(condition)
        if z3.is_true(condition):
            state.pc = self.jump_destination(destination)
        elif not z3.is_false(condition):
            if pc in ABI_BRANCHES:
                taken = reachable(condition, self.assumptions)
                skipped = reachable(z3.Not(condition), self.assumptions)
                if taken == skipped:
                    raise ValueError(f"ABI branch {pc:#x} is undecided or unreachable")
                if taken:
                    state.pc = self.jump_destination(destination)
            elif pc == CODEWORD_BRANCH:
                # Relate the actual packed arithmetic to the separately proved
                # reduction before choosing this case's reference branch.
                kind, _, hash_result = self.transcript.events[self.transcript.cursor - 1]
                if kind != "hash":
                    raise ValueError("The codeword branch has no preceding hash")
                digits = high128(hash_result)
                _, packed_sum = digit_sum_expressions(self.digit_sum, digits)
                prove("bytecode codeword branch", condition == (packed_sum != 128))
                if self.transcript.branch_yul(sum_digits(radix4(digits)) != 128):
                    state.pc = self.jump_destination(destination)
            elif pc == NODE_ORDER_BRANCH:
                jump = state.fork(self.jump_destination(destination))
                fallthrough = state.fork(state.pc)
                cursor = self.transcript.cursor
                for branch in (jump, fallthrough):
                    self.run(branch, stop=NODE_ORDER_JOIN)
                    if branch.memory.touched or self.transcript.cursor != cursor:
                        raise ValueError("Merkle node-order branch has unmodeled side effects")
                state.stack = [
                    z3.simplify(z3.If(condition, a, b)) for a, b in zip(jump.stack, fallthrough.stack, strict=True)
                ]
                state.pc = NODE_ORDER_JOIN
            else:
                raise ValueError(f"Unhandled symbolic JUMPI at {pc:#x}")

    def run(self, state, stop=None):
        while state.pc != stop:
            self.steps += 1
            if self.steps > 1_000_000:
                raise ValueError("Bytecode execution exceeded its instruction budget")
            if len(state.stack) > 1024:
                raise ValueError("EVM stack overflow")
            pc = state.pc
            stack = state.stack
            if pc == CHAIN_ENTRY and not z3.is_bv_value(stack[-2]):
                self.split_chain(state)
                continue
            op, immediate, state.pc = self.code[pc]
            if op in BINARY:
                stack.append(z3.simplify(BINARY[op](stack.pop(), stack.pop())))
            elif op in COMPARE:
                stack.append(z3.simplify(z3.If(COMPARE[op](stack.pop(), stack.pop()), word(1), word(0))))
            elif 0x5F <= op <= 0x7F:
                stack.append(word(immediate))
            elif 0x80 <= op <= 0x8F:
                stack.append(stack[-(op - 0x7F)])
            elif 0x90 <= op <= 0x9F:
                other = -(op - 0x8E)
                stack[-1], stack[other] = stack[other], stack[-1]
            elif op == 0x15:  # ISZERO
                stack.append(z3.simplify(z3.If(stack.pop() == 0, word(1), word(0))))
            elif op == 0x20:  # KECCAK256
                offset, size = concrete(stack.pop(), "hash offset"), concrete(stack.pop(), "hash size")
                stack.append(self.transcript.hash_yul(state.memory.read(offset, size)))
            elif op == 0x34:  # CALLVALUE, the nonpayable ABI call carries zero value
                stack.append(word(0))
            elif op == 0x35:  # CALLDATALOAD
                stack.append(self.calldata.load_word(stack.pop()))
            elif op == 0x36:  # CALLDATASIZE
                stack.append(self.calldata.size)
            elif op == 0x50:  # POP
                stack.pop()
            elif op == 0x51:  # MLOAD
                stack.append(state.memory.read(concrete(stack.pop(), "load address"), 32))
            elif op == 0x52:  # MSTORE
                state.memory.write_word(concrete(stack.pop(), "store address"), stack.pop())
            elif op == 0x56:  # JUMP
                state.pc = self.jump_destination(stack.pop())
            elif op == 0x57:  # JUMPI
                self.choose_branch(state, pc, stack.pop(), stack.pop())
            elif op == 0x5B:  # JUMPDEST
                continue
            elif op == 0xF3:  # RETURN
                if stop is not None:
                    raise ValueError(f"EVM returned before reaching proof join {stop:#x}")
                offset, size = concrete(stack.pop(), "return offset"), concrete(stack.pop(), "return size")
                if size != 32:
                    raise ValueError(f"Unexpected return size {size}")
                return state.memory.read(offset, size)
            else:
                raise ValueError(f"Unsupported or exceptional opcode {op:#x} at {pc:#x}")


def prove_runtime_case(code, digit_sum, reject_layer=None, wrong_length=False):
    public_key, message = z3.BitVecs("public_key message", 256)
    signature = SymbolicBytes("signature_bytes")
    length = z3.BitVec("wrong_signature_length", 256) if wrong_length else word(SIGNATURE_BYTES)
    calldata = Calldata(length, signature, public_key, message)
    transcript = Transcript(reject_layer)
    if wrong_length:
        expected = z3.BoolVal(False)
        assumptions = (length != SIGNATURE_BYTES,)
    else:
        expected = reference_verify(
            public_key, message, signature.read, transcript.hash_reference, transcript.branch_reference,
        )
        assumptions = ()
    machine = VerifierBytecode(code, calldata, transcript, digit_sum, assumptions)
    if not reachable(z3.BoolVal(True), machine.assumptions):
        raise ValueError("The ABI proof assumptions admit no calls")
    actual = machine.run(State())
    if transcript.cursor != len(transcript.events):
        raise ValueError(f"Bytecode skipped {len(transcript.events) - transcript.cursor} reference events")
    prove("32-byte ABI return matches reference", actual == z3.If(expected, word(1), word(0)))
    label = "all layers"
    if wrong_length:
        label = "non-profile lengths"
    elif reject_layer is not None:
        label = f"reject layer {reject_layer}"
    print(f"Proved compiled EVM verifier for {label} ({transcript.cursor} hash and branch comparisons).", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "artifact", type=Path, nargs="?", default=Path("out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json")
    )
    args = parser.parse_args()
    check_upstream_lock()
    artifact = json.loads(args.artifact.read_text())
    digit_sum = named(verifier_assembly(artifact), "digitSum")
    prove_digit_sum(digit_sum)
    code = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    prove_runtime_case(code, digit_sum, wrong_length=True)
    for reject_layer in (0, 1, 2, None):
        prove_runtime_case(code, digit_sum, reject_layer)
    print(f"Proved runtime Keccak-256 0x{keccak(code).hex()}")


if __name__ == "__main__":
    main()
