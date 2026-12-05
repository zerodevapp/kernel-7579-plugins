#!/usr/bin/env python3
"""Mutation check. Each mutant weakens one check of the Verity sources. A mutant is killed by
the tests when the Foundry suite fails on its bytecode, and by the proofs when `lake build`
fails. Every mutant must be killed by the tests. A V, S or W mutant (a security check of a
contract, or a step of the verifier) must also be killed by the proofs. G mutants (ABI-strictness guards, which only add
reverts) and M mutants (the hand-written verifier module, which the proofs trust) cannot be:
the theorems say what a successful call implies.

    scripts/mutate.py            all mutants
    scripts/mutate.py V8 S1      only these

Exit 0 when every mutant is killed as required."""
import os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
V, S, M = "LeanSphincs/Validator.lean", "LeanSphincs/Signer.lean", "LeanSphincs/VerifyModule.lean"
W = "LeanSphincs/Verifier.lean"

# (id, file, occurrence (0-based), old, new, what it weakens)
MUTANTS = [
    ("V1", V, 0, "requireError (flag == 0) KeyAlreadyInstalled()", "requireError (flag == flag) KeyAlreadyInstalled()", "install over an existing key"),
    ("V2", V, 0, "requireError (bytesLength data == 32) InvalidKeyData()", "requireError (bytesLength data == 32 || bytesLength data == 33) InvalidKeyData()", "install with 33 bytes"),
    ("V3", V, 0, "setMapping installed sender 1", "setMapping installed sender 0", "install does not set the flag"),
    ("V4", V, 0, "requireError (flag != 0) UnexpectedKey()", "requireError (flag == flag) UnexpectedKey()", "uninstall without a key"),
    ("V5", V, 0, "setMapping publicKeys sender 0", "setMapping publicKeys sender oldKey", "uninstall keeps the key"),
    ("V6", V, 0, "requireError (flag != 0 && key == expected) UnexpectedKey()", "requireError (flag != 0) UnexpectedKey()", "replace without the expected key"),
    ("V7", V, 0, "requireError (flag != 0 && key == expected) UnexpectedKey()", "requireError (key == expected) UnexpectedKey()", "replace without an installed key"),
    ("V8", V, 0, "if sender != op.sender || flag == 0 then", "if flag == 0 then", "validate for another sender"),
    ("V9", V, 0, "if sender != op.sender || flag == 0 then", "if sender != op.sender then", "validate without an installed key"),
    ("V10", V, 0, "if publicKey != key then", "if publicKey != publicKey then", "validate any key"),
    ("V11", V, 0, "nonceMode != 0 && nonceMode != 8", "nonceMode != 0 && nonceMode != 9", "direct nonce mode 9 instead of 8"),
    ("V12", V, 0, "mstore base userOpTypeHash", "mstore base kernelTypeHash", "user-op digest under the ERC-1271 domain"),
    ("V13", V, 0, "mstore (add base 32) userOpHash", "mstore (add base 32) 0", "user-op digest without the hash"),
    ("V14", V, 0, "if ok == 1 then", "if ok == ok then", "verifier answer ignored"),
    ("V26", V, 1, "if ok == 1 then", "if ok == ok then", "ERC-1271 verifier answer ignored"),
    ("V15", V, 0, "add base 196, signatureSize]", "add base 164, signatureSize]", "witness read from the wrong offset"),
    ("V16", V, 0, "if nonceMode != 0 || aggregatorAddr == 0 then", "if aggregatorAddr == 0 then", "aggregated with any nonce mode"),
    ("V17", V, 0, "(tag == compactTag && size == headerSize)", "(tag == compactTag)", "compact tag with a long envelope"),
    ("V18", V, 0, "if tag == directTag && size == directSize then", "if tag == originalTag && size == directSize then", "original envelopes verified directly"),
    ("V19", V, 0, "if tag != directTag || publicKey != key then", "if tag != directTag then", "ERC-1271 with any key"),
    ("V20", V, 0, "mstore (add base 32) cid", "mstore (add base 32) 0", "ERC-1271 digest without the chain id"),
    ("V21", V, 0, "mstore (add base 64) (addressToWord sender)", "mstore (add base 64) (addressToWord _requester)", "ERC-1271 digest bound to the requester"),
    ("V22", V, 0, "if flag == 0 || bytesLength signature != directSize then", "if bytesLength signature != directSize then", "ERC-1271 without an installed key"),
    ("V23", V, 0, "[addressToWord verifierAddr, publicKey, digest", "[addressToWord aggregatorAddr, publicKey, digest", "user-op verified by the aggregator address"),
    ("V24", V, 1, "[addressToWord verifierAddr, publicKey, digest", "[addressToWord aggregatorAddr, publicKey, digest", "ERC-1271 verified by the aggregator address"),
    ("V25", V, 0, "if tag != directTag || publicKey != key then", "if publicKey != key then", "ERC-1271 with any tag"),
    ("S1", S, 0, "    if shl 32 id != 0 then\n      return 1", "    if shl 32 id != shl 32 id then\n      return 1", "user-op under a malformed id"),
    ("S2", S, 0, "if shl 32 id != 0 || flag == 0 || bytesLength signature != directSize then", "if flag == 0 || bytesLength signature != directSize then", "ERC-1271 under a malformed id"),
    ("S3", S, 0, "setMapping installedCount sender (add count 1)", "setMapping installedCount sender (add count 2)", "install counts twice"),
    ("S4", S, 0, "setMapping installedCount sender (sub count 1)", "setMapping installedCount sender count", "uninstall does not count down"),
    ("S5", S, 0, "let key := mload (add base 4)", "let key := mload (add base 5)", "install reads the key one byte late"),
    ("S6", S, 0, "requireError (flag != 0 && key == expected) UnexpectedKey()", "requireError (key == expected) UnexpectedKey()", "replace without an installed key"),
    ("S7", S, 0, "setMappingN installed [sender, permission] 0", "setMappingN installed [sender, permission] 1", "uninstall keeps the flag"),
    ("S8", S, 0, "if sender != op.sender || flag == 0 then", "if flag == 0 then", "user-op for another sender"),
    ("S12", S, 0, "if sender != op.sender || flag == 0 then", "if sender != op.sender then", "user-op without an installed key"),
    ("S9", S, 0, "if publicKey != key then", "if publicKey != publicKey then", "user-op with any key"),
    ("S10", S, 0, "if tag != directTag || publicKey != key then", "if tag != directTag then", "ERC-1271 with any key"),
    ("S11", S, 0, "let permission := shl 224 (shr 224 (mload base))", "let permission := mload base", "install under a permission with dirty low bytes"),
    ("G1", V, 0, "if slt (sub calldatasize start) 288 then", "if slt (sub calldatasize start) 0 then", "user-op head past the end of calldata"),
    ("G2", V, 0, "if shr 160 (calldataload start) != 0 then", "if shr 255 (calldataload start) != 0 then", "sender with dirty high bits"),
    ("G3", V, 0, "if sgt (add (add tail rel) 32) (sub calldatasize length) then", "if sgt (add (add tail rel) 32) calldatasize then", "signature past the end of calldata"),
    ("G4", S, 0, "if slt (sub calldatasize start) 288 then", "if slt (sub calldatasize start) 0 then", "signer: user-op head past the end of calldata"),
    ("G5", S, 0, "if sgt (add (add tail rel) 32) (sub calldatasize length) then", "if sgt (add (add tail rel) 32) calldatasize then", "signer: signature past the end of calldata"),
    ("W1", W, 0, 'forEach "level" 10 (do', 'forEach "level" 9 (do', "verifier: FORS trees of height 9"),
    ("W2", W, 0, "(bitOr forsTree (bitOr (shl 32 (add level 1)) parent))", "(bitOr forsTree (bitOr (shl 32 level) parent))", "verifier: FORS node address one level low"),
    ("W3", W, 0, "if sum != 128 then", "if sum != 127 then", "verifier: checksum 127"),
    ("W4", W, 0, "if bitAnd index 1 == 0 then", "if bitAnd index 1 != 0 then", "verifier: children swapped"),
    ("W5", W, 0, 'forEach "step" (sub 3 digit) (do', 'forEach "step" (sub 2 digit) (do', "verifier: chains one step short"),
    ("W6", W, 0, "(add (add sig 4240) (mul 1156 layer))", "(add (add sig 4240) (mul 1155 layer))", "verifier: layers read one byte early"),
    ("W7", W, 0, "return (ok == 1 && shr 128 node == bitAnd publicKey low128)", "return (shr 128 node == bitAnd publicKey low128)", "verifier: checksum ignored"),
    ("W8", W, 0, "return (ok == 1 && shr 128 node == bitAnd publicKey low128)", "return (ok == 1)", "verifier: root not compared"),
    ("W9", W, 0, "mstore (add work 48) digest", "mstore (add work 48) 0", "verifier: digest not hashed"),
    ("W10", W, 0, "if bytesLength signature != signatureBytes then", "if bytesLength signature < signatureBytes then", "verifier: longer signatures accepted"),
    ("M1", M, 0, 'stmt "mstore" [call "add" [id "__lsv_sig", id "__lsv_len"], lit 0],', "", "ABI padding not zeroed"),
    ("M2", M, 0, 'stmt "mstore" [call "add" [id "__lsv_ptr", lit 68], lit 96],', 'stmt "mstore" [call "add" [id "__lsv_ptr", lit 68], lit 64],', "wrong bytes offset"),
    ("M3", M, 0, 'YulStmt.if_ (call "gt" [id resultVar, lit 1]) [stmt "revert" [lit 0, lit 0]]]]', "]]", "non-bool answer accepted"),
    ("M4", M, 0, 'YulStmt.if_ (call "lt" [call "returndatasize" [], lit 32]) [stmt "revert" [lit 0, lit 0]],', "", "short answer accepted"),
    ("M5", M, 0, 'stmt "mstore" [call "add" [id "__lsv_ptr", lit 36], digest],', 'stmt "mstore" [call "add" [id "__lsv_ptr", lit 36], pk],', "digest replaced by the key"),
]
MUTANTS = [m for m in MUTANTS if m[5] is not None]

# Mutants no call can tell apart from the original. The signer keys its storage by the whole
# 32-byte id, so an id that is not a permission finds no key and is rejected with or without
# the explicit check. The proofs still require the check: `IsPermission` is part of every
# accepting answer.
#
# M1 removes the zeroing of the ABI padding after the signature. The contracts never write
# that memory before the call, and memory starts zeroed, so the padding is zero either way.
EQUIVALENT = {"S1", "S2", "M1"}

# Mutants only the proofs can catch. W7 drops the WOTS+C checksum. A signature that passes
# every other check but fails the checksum would need 64 hash chains that all run forwards for
# a second counter: no test vector has one, and finding one is the forgery the checksum exists
# to prevent. The specification has the checksum, so the equivalence proof breaks.
PROOF_ONLY = {"W7"}


def run(cmd, cwd):
    # more fuzz runs than the default: a guard mutant only shows on malformed calldata
    env = dict(os.environ, FOUNDRY_FUZZ_RUNS=os.environ.get("FOUNDRY_FUZZ_RUNS", "3000"))
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def nth_replace(text, old, new, n):
    at = -1
    for _ in range(n + 1):
        at = text.find(old, at + 1)
        if at < 0:
            return None
    return text[:at] + new + text[at + len(old):]


def main():
    chosen = set(sys.argv[1:])
    failed = []
    for name, rel, n, old, new, what in MUTANTS:
        if chosen and name not in chosen:
            continue
        path = ROOT / rel
        original = path.read_text()
        mutated = nth_replace(original, old, new, n)
        if mutated is None:
            print(f"{name}: pattern not found in {rel}")
            failed.append(name)
            continue
        try:
            path.write_text(mutated)
            built = run(["scripts/build-evm.sh"], ROOT) == 0
            tests = "n/a (did not compile)" if not built else (
                "killed" if run(["forge", "test", "--match-path", "test/verity/*"], ROOT.parent) != 0 else "SURVIVED")
            proofs = "n/a" if name[0] in "GM" else (
                "killed" if run(["lake", "build", "LeanSphincs"], ROOT) != 0 else "SURVIVED")
        finally:
            path.write_text(original)
        if name in EQUIVALENT and tests == "SURVIVED":
            tests = "equivalent"
        if name in PROOF_ONLY and tests == "SURVIVED" and proofs == "killed":
            tests = "cannot tell"
        print(f"{name}: tests {tests}, proofs {proofs} - {what}", flush=True)
        if "SURVIVED" in (tests, proofs) or not built:
            failed.append(name)
    run(["scripts/build-evm.sh"], ROOT)
    if failed:
        print("not killed:", " ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
