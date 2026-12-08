"""Symbolically execute the deployed unrolled verifier's EVM instructions against the reference.

The comparison lean_sphincs_bytecode.py makes for LeanSphincsVerifierEVM, for the runtime
bytecode of LeanSphincsVerifierUnrolled: for every call the ABI accepts, every Keccak input
and the returned word agree with the reference.

No instruction address is written here. A branch on symbolic data is one of three things,
and each is checked rather than assumed:
  - decided by the ABI conditions alone;
  - a codeword check, where the reference's next event is its codeword decision;
  - the first branch of a chain, on the chain's digit. The four digits are run apart to the
    instruction after that branch, where the compiler's out-of-line chain bodies return, and
    joined there. A run that does not arrive there fails.
"""

import argparse
import json
from pathlib import Path

import z3
from eth_hash.auto import keccak

from lean_sphincs_arithmetic import named, prove_digit_sum
from lean_sphincs_bytecode import VerifierBytecode, prove_runtime_case, reachable
from lean_sphincs_equivalence import check_upstream_lock
from lean_sphincs_reference import select
from lean_sphincs_unrolled_yul import verifier_assembly, write
from lean_sphincs_yul import truth


class UnrolledBytecode(VerifierBytecode):
    chain_entry = None
    digits = ()  # of the layer's codeword hash
    chain = 0  # how many of the layer's chains have been walked
    case = None  # inside a chain: its digit and the value assumed for it

    def store(self, memory, address, data):
        write(memory, address, data)

    def decide(self, state, destination, condition, assumptions):
        taken = reachable(condition, assumptions)
        if taken == reachable(z3.Not(condition), assumptions):
            return False
        if taken:
            state.pc = self.jump_destination(destination)
        return True

    def choose_branch(self, state, pc, destination, word):
        condition = truth(word)
        if z3.is_true(condition):
            state.pc = self.jump_destination(destination)
        elif z3.is_false(condition):
            pass
        elif self.case is not None:
            digit, value = self.case
            if not self.decide(state, destination, condition, (digit == value,)):
                raise ValueError(f"The chain's digit does not decide the JUMPI at {pc:#x}")
        elif self.decide(state, destination, condition, self.assumptions):
            pass
        elif self.transcript.events[self.transcript.cursor:][:1] and (
            self.transcript.events[self.transcript.cursor][0] == "codeword rejection"
        ):
            self.digits, self.chain = self.codeword(state, destination, condition), 0
        else:
            self.split_chain(state, pc, destination, word)

    def split_chain(self, state, pc, destination, word):
        if self.chain >= len(self.digits):
            raise ValueError(f"Unhandled symbolic JUMPI at {pc:#x}")
        digit = self.digits[self.chain]
        self.chain += 1
        join = state.pc
        branches = []
        for value in range(4):  # every value of a two-bit digit
            branch = state.fork(join)
            self.case = (digit, value)
            self.choose_branch(branch, pc, destination, word)
            self.run(branch, stop=join)
            branches.append(branch)
        self.case = None
        state.stack = [select(digit, options) for options in zip(*(b.stack for b in branches), strict=True)]
        state.memory.merge(lambda values: select(digit, values), [b.memory for b in branches])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "artifact", type=Path, nargs="?",
        default=Path("out/LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json"),
    )
    args = parser.parse_args()
    check_upstream_lock()
    artifact = json.loads(args.artifact.read_text())
    digit_sum = named(verifier_assembly(artifact), "digitSum")
    prove_digit_sum(digit_sum)
    code = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    prove_runtime_case(code, digit_sum, wrong_length=True, machine=UnrolledBytecode)
    for reject_layer in (0, 1, 2, None):
        prove_runtime_case(code, digit_sum, reject_layer, machine=UnrolledBytecode)
    print(f"Proved unrolled runtime Keccak-256 0x{keccak(code).hex()}")


if __name__ == "__main__":
    main()
