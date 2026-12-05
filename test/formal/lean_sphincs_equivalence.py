"""Prove the production verifier's Yul implements the pinned byte-level relation."""

import argparse
import hashlib
import json
from pathlib import Path

import z3
from eth_hash.auto import keccak

from lean_sphincs_arithmetic import named, prove, prove_digit_sum
from lean_sphincs_reference import bits, reference_verify
from lean_sphincs_yul import SymbolicBytes, VerifierYul


REFERENCE_REVISION = "de5d74a5ae9ce2390113fb0f6f83281fd357b3bb"
SIGNATURE_BYTES = 7740
KAT = "test/fixtures/lean_sphincs_known_answer.hex"
VECTORS = "test/fixtures/lean_sphincs_reference_cases.bin"
KAT_MESSAGE = bytes.fromhex("030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc")


class Transcript:
    """Share a hash result only after establishing equality of its preimages."""

    def __init__(self, reject_layer):
        self.reject_layer = reject_layer
        self.layer = 0
        self.events = []
        self.cursor = 0

    def hash_reference(self, preimage):
        result = z3.BitVec(f"hash_{len(self.events)}", 256)
        self.events.append(("hash", preimage, result))
        return result

    def branch_reference(self, condition):
        reject = self.layer == self.reject_layer
        self.layer += 1
        self.events.append(("codeword rejection", condition, reject))
        return reject

    def compare(self, kind, actual):
        if self.cursor == len(self.events):
            raise ValueError(f"Production Yul has an extra {kind} at event {self.cursor}")
        expected_kind, expected, result = self.events[self.cursor]
        if expected_kind != kind:
            raise ValueError(f"Expected {expected_kind} at event {self.cursor}, got {kind}")
        if actual.sort() != expected.sort():
            raise ValueError(f"{kind} {self.cursor}: production type {actual.sort()} differs from {expected.sort()}")
        prove(f"{kind} {self.cursor}", actual == expected)
        self.cursor += 1
        return result

    def hash_yul(self, preimage):
        return self.compare("hash", preimage)

    def branch_yul(self, condition):
        return self.compare("codeword rejection", condition)


def verifier_assembly(artifact):
    contract = named(artifact["ast"]["nodes"], "LeanSphincsVerifierEVM")
    constant = named(contract["nodes"], "SIGNATURE_BYTES")
    verify = named(contract["nodes"], "verify")
    key, digest, signature = verify["parameters"]["parameters"]
    (valid,) = verify["returnParameters"]["parameters"]
    names = [key["name"], digest["name"], signature["name"], valid["name"]]
    types = [p["typeDescriptions"]["typeString"] for p in (key, digest, signature, valid)]
    if names != ["publicKey", "digest", "signature", "valid"] or types != ["bytes32", "bytes32", "bytes", "bool"]:
        raise ValueError("The verifier parameters no longer match the modeled ABI")
    if (verify["visibility"], verify["stateMutability"], signature["storageLocation"]) != ("external", "pure", "calldata"):
        raise ValueError("The verifier ABI or mutability has changed")

    guard, inline = verify["body"]["statements"]
    test = guard["condition"]
    length = test["leftExpression"]
    reject = guard["trueBody"]
    if not (
        constant["constant"] and constant["value"]["value"] == str(SIGNATURE_BYTES)
        and guard["nodeType"] == "IfStatement" and not guard.get("falseBody")
        and test["nodeType"] == "BinaryOperation" and test["operator"] == "!="
        and length["nodeType"] == "MemberAccess" and length["memberName"] == "length"
        and length["expression"]["referencedDeclaration"] == signature["id"]
        and test["rightExpression"]["referencedDeclaration"] == constant["id"]
        and reject["nodeType"] == "Return" and reject["expression"]["value"] == "false"
        and inline["nodeType"] == "InlineAssembly"
    ):
        raise ValueError("The verifier no longer has the modeled length guard and inline Yul entry point")

    references = {(ref["declaration"], ref.get("suffix")) for ref in inline["externalReferences"]}
    expected_refs = {(key["id"], None), (digest["id"], None), (signature["id"], "offset"), (valid["id"], None)}
    if references != expected_refs:
        raise ValueError("Yul references Solidity values outside the modeled ABI")
    return inline["AST"]["statements"]


def check_upstream_lock():
    reference = json.loads(Path("upstream.lock").read_text())["lean_sphincs"]
    if (reference["revision"], reference["signature_bytes"]) != (REFERENCE_REVISION, SIGNATURE_BYTES):
        raise ValueError("The pinned native verifier has changed. Review the reference relation before updating the pin.")
    for name in (KAT, VECTORS):
        if hashlib.sha256(Path(name).read_bytes()).hexdigest() != reference["fixture_sha256"][name]:
            raise ValueError(f"Reference fixture differs from upstream.lock: {name}")


def check_reference_vectors():
    def be(data):
        return bits(int.from_bytes(data, "big"), len(data) * 8)

    def hash_concrete(data):
        raw = z3.simplify(data).as_long().to_bytes(data.size() // 8, "big")
        return be(keccak(raw))

    def reject_concrete(condition):
        return z3.is_true(z3.simplify(condition))

    def check(key, message, signature, valid, label):
        if len(signature) == SIGNATURE_BYTES:
            outcome = reference_verify(
                be(key), be(message), lambda start, size: be(signature[start:start + size]),
                hash_concrete, reject_concrete,
            )
            outcome = z3.simplify(outcome)
            if not z3.is_true(outcome) and not z3.is_false(outcome):
                raise ValueError(f"Reference left a symbolic result for concrete case {label}")
            actual = z3.is_true(outcome)
        else:
            actual = False
        if actual != valid:
            raise ValueError(f"Independent reference disagrees with fixture {label}")

    key, signature = (bytes.fromhex(line) for line in Path(KAT).read_text().splitlines())
    check(key, KAT_MESSAGE, signature, True, "known answer")
    vectors = Path(VECTORS).read_bytes()
    cursor = 0
    for i in range(36):
        header = vectors[cursor:cursor + 67]
        if len(header) != 67 or header[64] > 1:
            raise ValueError(f"Malformed native vector header {i}")
        size = int.from_bytes(header[65:67], "big")
        cursor += 67
        signature = vectors[cursor:cursor + size]
        if len(signature) != size:
            raise ValueError(f"Truncated native vector {i}")
        check(header[:32], header[32:64], signature, bool(header[64]), i)
        cursor += size
    if cursor != len(vectors):
        raise ValueError("Trailing bytes in native reference vectors")
    print("The independent reference agrees with the known answer and all 36 native vectors.", flush=True)


def prove_case(assembly, reject_layer):
    key, message = z3.BitVecs("public_key message", 256)
    calldata = SymbolicBytes("calldata")
    transcript = Transcript(reject_layer)

    def signature(offset, size):
        if offset < 0 or offset + size > SIGNATURE_BYTES:
            raise ValueError(f"Reference reads outside the signature: {offset}, {size}")
        return calldata.read(offset, size)

    expected = reference_verify(key, message, signature, transcript.hash_reference, transcript.branch_reference)
    actual = VerifierYul(assembly, calldata, transcript).verify(key, message)
    if transcript.cursor != len(transcript.events):
        raise ValueError(f"Production Yul skipped {len(transcript.events) - transcript.cursor} reference events")
    prove("return value", actual == expected)
    label = f"layer {reject_layer} rejects its codeword" if reject_layer is not None else "all layers accept their codewords"
    print(f"Proved verifier equivalence when {label} ({transcript.cursor} hash and branch comparisons).", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "artifact", type=Path, nargs="?", default=Path("out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json")
    )
    args = parser.parse_args()
    check_upstream_lock()
    check_reference_vectors()
    artifact = json.loads(args.artifact.read_text())
    assembly = verifier_assembly(artifact)
    prove_digit_sum(named(assembly, "digitSum"))
    for reject_layer in (0, 1, 2, None):
        prove_case(assembly, reject_layer)
    runtime = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    print(f"Foundry artifact runtime Keccak-256 0x{keccak(runtime).hex()}")


if __name__ == "__main__":
    main()
