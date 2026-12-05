"""Prove the Verity verifier's Yul implements the pinned byte-level relation.

`verity/LeanSphincs/VerifierProofs.lean` proves that the Verity verifier computes the Lean
specification. This check proves that the Yul Verity generated for it computes the reference
in lean_sphincs_reference.py, the one the Solidity verifier's Yul and bytecode are checked
against. The two together relate the Lean specification to the reference for every input,
given that Verity's compiler preserves the meaning of the contract.

The check covers the body of `verify` for a 7,740-byte signature, as solc's Yul AST reports
it. The ABI decoding before it is Verity's generated decoder and is not modeled.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess

import z3

from lean_sphincs_arithmetic import prove
from lean_sphincs_equivalence import SIGNATURE_BYTES, Transcript, check_upstream_lock
from lean_sphincs_reference import bits, reference_verify, select
from lean_sphincs_yul import WORD, Scratch, SymbolicBytes, VerifierYul, bounded_offset, truth

SELECTOR = "0xde12c640"
# The contract reads memory from its free pointer up to the end of the copied signature,
# and one word past the last 16-byte node.
MEMORY_BYTES = 1280 + SIGNATURE_BYTES + 16


class Returned(Exception):
    """Yul return ends the call."""


class VerityTranscript(Transcript):
    """The reference decides each codeword before it walks the chains. This contract walks
    the chains first, adding up the digits as it goes, and decides after. Every reference
    event is still matched exactly once: the decision is held until the contract reaches it.
    """

    def __init__(self, reject_layer):
        super().__init__(reject_layer)
        self.pending = None
        self.rejected = False
        self.unconstrained = 0

    def hash_yul(self, preimage):
        if self.pending is None and self.cursor < len(self.events) and self.events[self.cursor][0] != "hash":
            self.pending = self.events[self.cursor]
            self.cursor += 1
        if self.rejected or (self.pending is not None and self.pending[2]):
            # The reference has stopped. Whatever the contract hashes from here on, it must
            # still answer false.
            self.unconstrained += 1
            return z3.BitVec(f"after_rejection_{self.unconstrained}", 256)
        return self.compare("hash", preimage)

    def branch_yul(self, condition):
        _, expected, reject = self.pending
        # A 256-bit running sum against the reference's 8-bit one: about half a minute.
        solver = z3.Solver()
        solver.set(timeout=300_000)
        solver.add(condition != expected)
        if solver.check() != z3.unsat:
            raise SystemExit(f"codeword rejection before event {self.cursor}: not proved")
        self.pending = None
        self.rejected = reject
        return reject


class VerityYul(VerifierYul):
    def __init__(self, functions, calldata, transcript):
        super().__init__(functions, calldata, transcript, Scratch(SymbolicBytes("initial_memory"), MEMORY_BYTES))
        self.result = None

    def run(self, body, key, message):
        values = {
            "publicKey": key, "digest": message,
            "signature_data_offset": self.calldata_base, "signature_length": bits(SIGNATURE_BYTES, WORD),
        }
        try:
            self.block(body, values)
        except Returned:
            return truth(self.result)
        raise ValueError("The verifier body did not return")

    def call(self, name, args):
        match name, args:
            case "mload", (addr,) if not (z3.is_bv_value(addr) and addr.as_long() == 0x40):
                return self.memory.read(bounded_offset(addr, self.work_base), 32)
            case "mstore", (addr, word) if z3.is_bv_value(addr) and addr.as_long() == 0 and self.result is None:
                self.result = word
                return ()
            case "return", (start, size) if self.result is not None and (start.as_long(), size.as_long()) == (0, 32):
                raise Returned()
            case "calldatacopy", (target, source, size):
                offset = bounded_offset(target, self.work_base)
                if bounded_offset(source, self.calldata_base) != 0 or size.as_long() != SIGNATURE_BYTES:
                    raise ValueError("The verifier copies something other than the signature")
                for i in range(SIGNATURE_BYTES):
                    self.memory.bytes[offset + i] = self.calldata.read(i, 1)
                    self.memory.touched.add(offset + i)
                return ()
            case "div", (left, right) if z3.is_bv_value(right) and right.as_long() != 0:
                return z3.simplify(z3.UDiv(left, right))
        return super().call(name, args)

    def block(self, block, values):
        for stmt in block["statements"]:
            if stmt["nodeType"] == "YulBlock":
                self.scoped(stmt, values)
            else:
                super().block({"statements": [stmt]}, values)

    def if_statement(self, stmt, values):
        condition = truth(self.scalar(stmt["condition"], values))
        if z3.is_false(condition):
            return
        if z3.is_true(condition):
            return self.scoped(stmt["body"], values)
        if self.transcript.pending is not None and [s["nodeType"] for s in stmt["body"]["statements"]] == ["YulAssignment"]:
            # `if iszero(eq(sum, 128)) { ok := 0 }`: the codeword decision.
            if self.transcript.branch_yul(condition):
                self.scoped(stmt["body"], values)
            return
        base, taken, cursor = self.memory, values.copy(), self.transcript.cursor
        self.memory = base.fork()
        self.scoped(stmt["body"], taken)
        branch, self.memory = self.memory, base
        if self.transcript.cursor != cursor:
            raise ValueError("A symbolic branch hashes")
        for offset in branch.touched:
            base.bytes[offset] = z3.simplify(z3.If(condition, branch.get(offset), base.get(offset)))
            base.touched.add(offset)
        for name in values:
            if not z3.eq(values[name], taken[name]):
                values[name] = z3.simplify(z3.If(condition, taken[name], values[name]))

    def loop(self, stmt, values):
        if stmt["pre"]["statements"]:
            raise ValueError("solc no longer hoists the loop initialization")
        condition = truth(self.scalar(stmt["condition"], values))
        if z3.is_true(condition) or z3.is_false(condition):
            return self.run_loop(stmt, values)
        # The only data-dependent loop is a WOTS chain, as long as its radix-4 digit says.
        digit = values["digit"]
        prove("symbolic loop depends on a digit in 0..3", z3.ULE(digit, 3))
        base, results, memories = self.memory, [], []
        for case in range(4):
            self.memory = base.fork()
            branch = {
                name: z3.simplify(z3.substitute(value, (digit, bits(case, WORD)))) for name, value in values.items()
            }
            self.run_loop(stmt, branch)
            results.append(branch)
            memories.append(self.memory)
        self.memory = base
        self.memory.merge(lambda options: select(digit, options), memories)
        for name in values:
            values[name] = select(digit, tuple(branch[name] for branch in results))


def text(node):
    """Yul source for the few statements whose exact form the check relies on."""
    match node["nodeType"]:
        case "YulIdentifier":
            return node["name"]
        case "YulLiteral":
            return node["value"]
        case "YulFunctionCall":
            return f"{node['functionName']['name']}({', '.join(map(text, node['arguments']))})"
        case "YulExpressionStatement":
            return text(node["expression"])
        case "YulVariableDeclaration":
            return f"let {', '.join(v['name'] for v in node['variables'])} := {text(node['value'])}"
        case "YulBlock":
            return "{ " + " ".join(map(text, node["statements"])) + " }"
        case "YulIf":
            return f"if {text(node['condition'])} {text(node['body'])}"
    raise ValueError(f"Unexpected Yul node: {node['nodeType']}")


def verify_body(runtime):
    """The functions, and the body `verify` runs when the signature has the right length."""
    main, *functions = runtime["statements"]
    if any(node["nodeType"] != "YulFunctionDefinition" for node in functions):
        raise ValueError("The runtime code is no longer one block followed by functions")
    (switch,) = (
        stmt for outer in main["statements"] if outer["nodeType"] == "YulIf"
        for stmt in outer["body"]["statements"] if stmt["nodeType"] == "YulSwitch"
    )
    (case,) = (case for case in switch["cases"] if case["value"] != "default" and text(case["value"]) == SELECTOR)
    *_, flag, wrong, right = case["body"]["statements"]
    name = flag["variables"][0]["name"]
    if (
        text(flag) != f"let {name} := iszero(eq(signature_length, {SIGNATURE_BYTES}))"
        or text(wrong) != f"if {name} {{ mstore(0, 0) return(0, 32) }}"
        or text(right["condition"]) != f"iszero({name})"
    ):
        raise ValueError("verify no longer answers false for other lengths before its body")
    return functions, right["body"]


def prove_case(functions, body, reject_layer):
    key, message = z3.BitVecs("public_key message", 256)
    calldata = SymbolicBytes("calldata")
    transcript = VerityTranscript(reject_layer)

    def signature(offset, size):
        if offset < 0 or offset + size > SIGNATURE_BYTES:
            raise ValueError(f"Reference reads outside the signature: {offset}, {size}")
        return calldata.read(offset, size)

    expected = reference_verify(key, message, signature, transcript.hash_reference, transcript.branch_reference)
    actual = VerityYul(functions, calldata, transcript).run(body, key, message)
    if transcript.cursor != len(transcript.events) or transcript.pending is not None:
        raise ValueError(f"The Verity Yul skipped {len(transcript.events) - transcript.cursor} reference events")
    prove("return value", actual == expected)
    label = f"layer {reject_layer} rejects its codeword" if reject_layer is not None else "all layers accept their codewords"
    print(
        f"Proved Verity verifier equivalence when {label} ({transcript.cursor} hash and branch comparisons, "
        f"{transcript.unconstrained} hashes after the rejection).",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("yul", type=Path, nargs="?", default=Path("verity/artifacts/LeanSphincsVerifier.yul"))
    args = parser.parse_args()
    check_upstream_lock()
    solc = os.environ.get("SOLC", "solc")
    if "0.8.30" not in subprocess.check_output([solc, "--version"], text=True):
        raise ValueError("The Verity build uses solc 0.8.30")
    output = subprocess.check_output([solc, "--strict-assembly", "--ast-compact-json", args.yul], text=True)
    (runtime,) = json.loads(output[output.index("{"):])["subObjects"]
    functions, body = verify_body(runtime["code"]["block"])
    for reject_layer in (0, 1, 2, None):
        prove_case(functions, body, reject_layer)


if __name__ == "__main__":
    main()
