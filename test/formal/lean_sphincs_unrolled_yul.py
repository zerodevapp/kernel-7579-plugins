"""Prove the unrolled verifier's Yul implements the pinned byte-level relation.

The same comparison as lean_sphincs_equivalence.py makes for LeanSphincsVerifierEVM, against
the same reference, for LeanSphincsVerifierUnrolled: for every public key, digest and
7,740-byte signature, and each of the four codeword outcomes, every Keccak input and the
returned word agree.

It covers the inline assembly as solc's AST of the Solidity source gives it. The compiled
bytecode is not checked here: lean_sphincs_bytecode.py is written for the other verifier's
shape. test/LeanSphincsVerifierUnrolled.t.sol runs the two verifiers' bytecode against each
other.
"""

import argparse
import json
from pathlib import Path

import z3

from lean_sphincs_arithmetic import named, prove, prove_digit_sum
from lean_sphincs_equivalence import SIGNATURE_BYTES, Transcript, check_upstream_lock
from lean_sphincs_reference import bits, reference_verify, select
from lean_sphincs_yul import WORD, Scratch, SymbolicBytes, VerifierYul, bounded_offset, truth

# The two hash windows end at 0xb0 + 64 * 16; a word written at the last value runs 16 past.
MEMORY_BYTES = 0xB0 + 64 * 16 + 16


class Returned(Exception):
    """Yul return ends the call."""


class UnrolledYul(VerifierYul):
    """The verifier's assembly, which addresses memory by fixed numbers."""

    def __init__(self, assembly, calldata, transcript):
        super().__init__(assembly, calldata, transcript, Scratch(SymbolicBytes("initial_memory"), MEMORY_BYTES))
        self.result = None

    def run(self, key, message):
        values = {"publicKey": key, "digest": message, "signature.offset": self.calldata_base}
        try:
            self.block({"statements": self.entry}, values)
        except Returned:
            return self.result
        raise ValueError("The assembly did not return")

    def places(self, address):
        """Where a write lands: one fixed offset, or one of two with the condition for the first."""
        address = z3.simplify(address)
        if z3.is_bv_value(address):
            return [address.as_long()], None
        solver, found = z3.Solver(), []
        for _ in range(2):
            if solver.check() != z3.sat:
                break
            found.append(solver.model().eval(address, model_completion=True).as_long())
            solver.add(address != found[-1])
        if len(found) != 2 or solver.check() != z3.unsat:
            raise ValueError(f"A memory address has other than one or two values: {address}")
        return found, address == found[0]

    def write(self, address, data):
        """Write a bit vector of whole bytes at an address with at most two values."""
        offsets, first = self.places(address)
        size = data.size() // 8
        forks = []
        for offset in offsets:
            fork = self.memory.fork() if first is not None else self.memory
            if offset < 0 or offset + size > fork.limit:
                raise ValueError(f"Write exceeds verifier memory: {offset}, {size}")
            for i in range(size):
                high = data.size() - 1 - 8 * i
                fork.bytes[offset + i] = z3.simplify(z3.Extract(high, high - 7, data))
                fork.touched.add(offset + i)
            forks.append(fork)
        if first is not None:
            self.memory.merge(lambda options: z3.simplify(z3.If(first, options[0], options[1])), forks)

    def call(self, name, args):
        match name, args:
            case "mstore", (address, word):
                self.write(address, word)
                return ()
            case "calldatacopy", (target, source, size):
                self.write(target, self.calldata.read(bounded_offset(source, self.calldata_base), size.as_long()))
                return ()
            case "calldataload", (address,):
                return self.calldata.read(bounded_offset(address, self.calldata_base), 32)
            case "keccak256", (address, size):
                return self.transcript.hash_yul(self.memory.read(address.as_long(), size.as_long()))
            case "return", (start, size) if (start.as_long(), size.as_long()) == (0, 32):
                self.result = self.memory.read(0, 32)
                raise Returned()
            case "xor", (left, right):
                return z3.simplify(left ^ right)
        return super().call(name, args)

    def block(self, block, values):
        statements = block["statements"]
        for at, stmt in enumerate(statements):
            if stmt["nodeType"] == "YulBlock":
                self.scoped(stmt, values)
                continue
            super().block({"statements": [stmt]}, values)
            declared = [variable["name"] for variable in stmt.get("variables", [])]
            if declared == ["d"] and not z3.is_bv_value(values["d"]):
                # A chain's digit. What follows in this block walks the chain from it.
                return self.chain({"statements": statements[at + 1:]}, values)

    def chain(self, rest, values):
        digit = values["d"]
        prove("a chain's digit is in 0..3", z3.ULE(digit, 3))
        base, results, memories = self.memory, [], []
        for case in range(4):
            self.memory = base.fork()
            branch = values | {"d": bits(case, WORD)}
            self.block(rest, branch)
            results.append(branch)
            memories.append(self.memory)
        self.memory = base
        self.memory.merge(lambda options: select(digit, options), memories)
        for name in values:
            if name != "d":
                values[name] = select(digit, tuple(branch[name] for branch in results))

    def if_statement(self, stmt, values):
        condition = truth(self.scalar(stmt["condition"], values))
        if z3.is_false(condition):
            return
        if z3.is_true(condition):
            return self.scoped(stmt["body"], values)
        last = stmt["body"]["statements"][-1]
        if last["nodeType"] == "YulExpressionStatement" and last["expression"]["functionName"]["name"] == "return":
            # `if iszero(eq(digitSum(digits), 128)) { mstore(0, 0) return(0, 32) }`
            if self.transcript.branch_yul(condition):
                self.scoped(stmt["body"], values)
            return
        raise ValueError("A symbolic branch other than a codeword check or a chain's digit")


def verifier_assembly(artifact):
    contract = named(artifact["ast"]["nodes"], "LeanSphincsVerifierUnrolled")
    constant = named(contract["nodes"], "SIGNATURE_BYTES")
    verify = named(contract["nodes"], "verify")
    key, digest, signature = verify["parameters"]["parameters"]
    types = [p["typeDescriptions"]["typeString"] for p in (key, digest, signature)]
    (result,) = verify["returnParameters"]["parameters"]
    if types != ["bytes32", "bytes32", "bytes"] or result["typeDescriptions"]["typeString"] != "bool":
        raise ValueError("The verifier parameters no longer match the modeled ABI")
    if (verify["visibility"], verify["stateMutability"], signature["storageLocation"]) != ("external", "pure", "calldata"):
        raise ValueError("The verifier ABI or mutability has changed")
    guard, inline = verify["body"]["statements"]
    test = guard["condition"]
    if not (
        constant["constant"] and constant["value"]["value"] == str(SIGNATURE_BYTES)
        and guard["nodeType"] == "IfStatement" and not guard.get("falseBody")
        and test["nodeType"] == "BinaryOperation" and test["operator"] == "!="
        and test["leftExpression"]["memberName"] == "length"
        and test["leftExpression"]["expression"]["referencedDeclaration"] == signature["id"]
        and test["rightExpression"]["referencedDeclaration"] == constant["id"]
        and guard["trueBody"]["nodeType"] == "Return" and guard["trueBody"]["expression"]["value"] == "false"
        and inline["nodeType"] == "InlineAssembly"
    ):
        raise ValueError("The verifier no longer has the modeled length guard and inline Yul entry point")
    references = {(ref["declaration"], ref.get("suffix")) for ref in inline["externalReferences"]}
    if references != {(key["id"], None), (digest["id"], None), (signature["id"], "offset")}:
        raise ValueError("Yul references Solidity values outside the modeled ABI")
    return inline["AST"]["statements"]


def prove_case(assembly, reject_layer):
    key, message = z3.BitVecs("public_key message", 256)
    calldata = SymbolicBytes("calldata")
    transcript = Transcript(reject_layer)

    def signature(offset, size):
        if offset < 0 or offset + size > SIGNATURE_BYTES:
            raise ValueError(f"Reference reads outside the signature: {offset}, {size}")
        return calldata.read(offset, size)

    expected = reference_verify(key, message, signature, transcript.hash_reference, transcript.branch_reference)
    actual = UnrolledYul(assembly, calldata, transcript).run(key, message)
    if transcript.cursor != len(transcript.events):
        raise ValueError(f"The unrolled Yul skipped {len(transcript.events) - transcript.cursor} reference events")
    prove("returned word", actual == z3.If(expected, bits(1, WORD), bits(0, WORD)))
    label = f"layer {reject_layer} rejects its codeword" if reject_layer is not None else "all layers accept their codewords"
    print(f"Proved unrolled verifier equivalence when {label} ({transcript.cursor} hash and branch comparisons).", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "artifact", type=Path, nargs="?",
        default=Path("out/LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json"),
    )
    args = parser.parse_args()
    check_upstream_lock()
    assembly = verifier_assembly(json.loads(args.artifact.read_text()))
    prove_digit_sum(named(assembly, "digitSum"))
    for reject_layer in (0, 1, 2, None):
        prove_case(assembly, reject_layer)


if __name__ == "__main__":
    main()
