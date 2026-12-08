"""Test the proof engines themselves: the checks must fail on wrong verifiers.

    interpreter   Run the EVM interpreter of lean_sphincs_bytecode.py as a plain EVM, with
                  concrete calldata and real Keccak, on the native vectors and on damaged
                  copies of them, for both verifiers' runtimes. It must answer as the native
                  verifier and the reference do.
    source        Mutants of LeanSphincsVerifierEVM.sol, compiled as the contract is.
                  lean_sphincs_equivalence.py and lean_sphincs_bytecode.py must both fail.
    bytecode      Mutants of the compiled runtime: one PUSH immediate changed in place, which
                  keeps every jump destination. lean_sphincs_bytecode.py must fail.
    unrolled      Mutants of LeanSphincsVerifierUnrolled.sol. lean_sphincs_unrolled_yul.py and
                  lean_sphincs_unrolled_bytecode.py must both fail.
    unrolled-bytecode
                  Mutants of the unrolled verifier's compiled runtime, made the same way.
                  lean_sphincs_unrolled_bytecode.py must fail. Not run by default: pass it.
    verity        Mutants of the Yul generated from the Verity verifier.
                  lean_sphincs_verity_yul.py must fail.

A mutant that a check accepts is printed as SURVIVED and fails the run, unless it is listed
below as equivalent, with the reason.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
FORMAL = Path(__file__).parent
ARTIFACT = ROOT / "out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json"
SOURCE = "src/utils/LeanSphincsVerifierEVM.sol"
VERITY_YUL = ROOT / "verity/artifacts/LeanSphincsVerifier.yul"

SOURCE_MUTANTS = [
    ("encoding address type", "or(key, shl(96, 7))", "or(key, shl(96, 6))"),
    ("encoding hash drops the counter", "keccak256(work, 68)", "keccak256(work, 64)"),
    ("codeword sum", "eq(digitSum(digits), 128)", "eq(digitSum(digits), 127)"),
    ("chain stops one step early", "lt(step, 3)", "lt(step, 2)"),
    ("node order", "sub(0, and(index, 1))", "sub(0, iszero(and(index, 1)))"),
    ("node order select", "mstore(add(work, 64), xor(sibling, swap))", "mstore(add(work, 64), xor(node, swap))"),
    ("layer offset", "opening := add(opening, 4240)", "opening := add(opening, 4224)"),
    ("index mask", "0x3ffffff)", "0x1ffffff)"),
    ("one FORS tree fewer", "lt(tree, 24)", "lt(tree, 23)"),
    ("root comparison", "ok := eq(shr(128, node), and(pk, 0xffffffffffffffffffffffffffffffff))", "ok := 1"),
    ("signature length", "SIGNATURE_BYTES = 7740", "SIGNATURE_BYTES = 7741"),
    ("seed prefix", "mstore(work, pk)\n", "mstore(work, message)\n"),
    ("digit sum mask", "0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)", "0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0e)"),
    ("FORS path height", "lt(height, 11)", "lt(height, 10)"),
    ("WOTS leaf address type", "or(key, shl(96, 1))", "or(key, shl(96, 2))"),
    ("top layer height", "if eq(layer, 2) { height := 10 }", "if eq(layer, 2) { height := 9 }"),
    ("codeword check dropped", "if iszero(eq(digitSum(digits), 128)) { leave }", ""),
]

UNROLLED_ARTIFACT = ROOT / "out/LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json"
UNROLLED_SOURCE = "src/utils/LeanSphincsVerifierUnrolled.sol"
UNROLLED_MUTANTS = [
    ("encoding address type", "mstore(0x10, or(key, shl(96, 7)))", "mstore(0x10, or(key, shl(96, 6)))"),
    ("encoding hash drops the counter", "keccak256(0x00, 68)", "keccak256(0x00, 64)"),
    ("codeword sum", "eq(digitSum(digits), 128)", "eq(digitSum(digits), 127)"),
    ("first chain stops one step early", "if lt(d, 3) {", "if lt(d, 2) {"),
    ("node order", "let s := and(shl(4, leaf), 0x10)", "let s := and(shl(3, leaf), 0x10)"),
    ("sibling over the node", "calldatacopy(sub(0x40, s)", "calldatacopy(add(0x30, s)"),
    ("index mask", "0x3ffffff)", "0x1ffffff)"),
    ("one FORS tree fewer", "lt(tree, 24)", "lt(tree, 23)"),
    ("root comparison", "mstore(0x00, eq(shr(128, node), and(publicKey, 0xffffffffffffffffffffffffffffffff)))", "mstore(0x00, 1)"),
    ("FORS roots address type", "mstore(0x90, xor(forsTree, shl(96, 7)))", "mstore(0x90, xor(forsTree, shl(96, 6)))"),
    ("WOTS leaf address type", "mstore(0x90, or(key, shl(96, 1)))", "mstore(0x90, or(key, shl(96, 2)))"),
    ("a chain step's address", "or(key, 0x100000001)", "or(key, 0x100000002)"),
    ("last chain end's place", "mstore(0x4a0, v)", "mstore(0x490, v)"),
    ("a path sibling's offset", "add(sig, 5268)", "add(sig, 5284)"),
    ("a chain's opening", "calldataload(add(opening, 16))", "calldataload(add(opening, 17))"),
    ("a chain's digit", "and(shr(124, digits), 3)", "and(shr(122, digits), 3)"),
]

VERITY_MUTANTS = [
    ("encoding address type", "or(layerKey, shl(96, 7))", "or(layerKey, shl(96, 6))"),
    ("layer offset", "mul(1156, layer)", "mul(1157, layer)"),
    ("codeword sum", "if iszero(eq(sum, 128))", "if iszero(eq(sum, 129))"),
    ("codeword check dropped", "ok := 0", "ok := 1"),
    ("node order", "let __ite_cond_4 := eq(and(index, 1), 0)", "let __ite_cond_4 := eq(and(index, 1), 1)"),
    ("chain length", "let __forEach_count := sub(3, digit)", "let __forEach_count := sub(2, digit)"),
    ("root comparison", "eq(shr(128, node), and(publicKey, 340282366920938463463374607431768211455))", "1"),
    ("index mask", "67108863", "33554431"),
    ("FORS leaf bits", "sub(246, mul(10, tree))", "sub(245, mul(10, tree))"),
    ("seed prefix", "mstore(work, publicKey)", "mstore(work, digest)"),
]

# PUSH immediates whose change the bytecode check must not be expected to notice.
EQUIVALENT_PUSHES = {
    0x005E: "the revert target of an ABI check. Only a malformed call jumps there, which the proof "
            "assumes away, and that call fails either way: by revert, or by an invalid jump.",
    0x0516: "not code: bytes of the compiler's metadata after the last instruction.",
}


UNROLLED_EQUIVALENT_PUSHES = {
    0x0000: "the first value of Solidity's free-memory pointer. The runtime reads it once, to place the "
            "32-byte answer to a wrong length, and where the answer is placed does not change what is returned.",
}


def check(script, *arguments):
    """Whether a check accepts, and the last line it printed."""
    env = os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(
        [sys.executable, FORMAL / script, *arguments], cwd=ROOT, env=env, capture_output=True, text=True, timeout=3600,
    )
    lines = (result.stdout + result.stderr).strip().splitlines()
    return result.returncode == 0, (lines[-1] if lines else "")[:110]


def report(kind, name, outcomes):
    survived = [script for script, (accepted, _) in outcomes.items() if accepted]
    for script, (accepted, line) in outcomes.items():
        print(f"{'SURVIVED' if accepted else 'killed  '} {kind}: {name} [{script}] {line}", flush=True)
    return bool(survived)


def source(path=SOURCE, mutants=None, scripts=("lean_sphincs_equivalence.py", "lean_sphincs_bytecode.py"), kind="source"):
    text = (ROOT / path).read_text()
    failed = False
    for name, old, new in mutants or SOURCE_MUTANTS:
        if text.count(old) < 1:
            raise SystemExit(f"mutant no longer applies: {name}")
        with TemporaryDirectory(prefix="lean-sphincs-mutant-") as directory:
            root = Path(directory)
            for item in ("foundry.toml", "remappings.txt"):
                shutil.copy(ROOT / item, root / item)
            (root / "dependencies").symlink_to(ROOT / "dependencies", target_is_directory=True)
            (root / "src/interfaces").mkdir(parents=True)
            (root / "src/utils").mkdir()
            shutil.copy(ROOT / "src/interfaces/ILeanSphincsVerifier.sol", root / "src/interfaces")
            (root / path).write_text(text.replace(old, new, 1))
            subprocess.run(["forge", "build", "--root", root], check=True, capture_output=True)
            contract = Path(path).stem
            artifact = root / f"out/{contract}.sol/{contract}.json"
            failed |= report(kind, name, {script: check(script, artifact) for script in scripts})
    return failed


def bytecode(every, artifact=ARTIFACT, script="lean_sphincs_bytecode.py", equivalent=EQUIVALENT_PUSHES):
    artifact = json.loads(artifact.read_text())
    code = bytearray.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    pushes, pc = [], 0
    while pc < len(code):
        width = code[pc] - 0x5F if 0x60 <= code[pc] <= 0x7F else 0
        if width and pc + width < len(code):
            pushes.append(pc)
        pc += 1 + width
    failed = False
    with TemporaryDirectory(prefix="lean-sphincs-mutant-") as directory:
        path = Path(directory) / "artifact.json"
        for pc in pushes[::every]:
            width = code[pc] - 0x5F
            mutated = code.copy()
            mutated[pc + width] ^= 1  # the low bit of the immediate
            artifact["deployedBytecode"]["object"] = "0x" + mutated.hex()
            path.write_text(json.dumps(artifact))
            name = f"PUSH{width} at {pc:#06x}, {bytes(code[pc + 1:pc + 1 + width]).hex()} with its low bit flipped"
            if pc in equivalent:
                print(f"equivalent bytecode: {name}: {equivalent[pc]}")
                continue
            failed |= report("bytecode", name, {script: check(script, path)})
    return failed


def verity():
    text = VERITY_YUL.read_text()
    failed = False
    with TemporaryDirectory(prefix="lean-sphincs-mutant-") as directory:
        path = Path(directory) / "LeanSphincsVerifier.yul"
        for name, old, new in VERITY_MUTANTS:
            if old not in text:
                raise SystemExit(f"mutant no longer applies: {name}")
            path.write_text(text.replace(old, new))
            failed |= report("verity", name, {"lean_sphincs_verity_yul.py": check("lean_sphincs_verity_yul.py", path)})
    return failed


def interpreter():
    """The EVM interpreter, run concretely, against the native verdicts and the reference."""
    import z3
    from eth_hash.auto import keccak

    from lean_sphincs_bytecode import State, VerifierBytecode
    from lean_sphincs_unrolled_bytecode import UnrolledBytecode
    from lean_sphincs_equivalence import KAT, KAT_MESSAGE, SIGNATURE_BYTES, VECTORS
    from lean_sphincs_reference import bits, reference_verify

    def be(data):
        return bits(int.from_bytes(data, "big"), len(data) * 8)

    def hash_concrete(data):
        return be(keccak(z3.simplify(data).as_long().to_bytes(data.size() // 8, "big")))

    class Concrete:
        """ABI calldata for `verify`, and a transcript that only hashes."""
        events, cursor, conditions = (), 0, ()

        def __init__(self, key, message, signature):
            padding = -len(signature) % 32
            self.data = (bytes.fromhex("de12c640") + key + message + (96).to_bytes(32, "big")
                         + len(signature).to_bytes(32, "big") + signature + bytes(padding))
            self.size = bits(len(self.data), 256)

        def load(self, address, size=32):
            at = z3.simplify(address).as_long()
            return be(self.data[at:at + size].ljust(size, b"\0"))

        hash_yul = staticmethod(hash_concrete)

    def machine(key, message, signature):
        calldata = Concrete(key, message, signature)
        words = {z3.simplify(run(code, calldata, calldata, None, ()).run(State())).as_long() for run, code in runtimes}
        if len(words) != 1:
            raise SystemExit("The two verifiers' runtimes disagree")
        return words.pop()

    def reference(key, message, signature):
        if len(signature) != SIGNATURE_BYTES:
            return 0
        outcome = reference_verify(
            be(key), be(message), lambda start, size: be(signature[start:start + size]),
            hash_concrete, lambda condition: z3.is_true(z3.simplify(condition)),
        )
        return int(z3.is_true(z3.simplify(outcome)))

    runtimes = [
        (run, bytes.fromhex(json.loads(artifact.read_text())["deployedBytecode"]["object"].removeprefix("0x")))
        for run, artifact in ((VerifierBytecode, ARTIFACT), (UnrolledBytecode, UNROLLED_ARTIFACT))
    ]
    key, signature = (bytes.fromhex(line) for line in (ROOT / KAT).read_text().splitlines())
    cases = [(key, KAT_MESSAGE, signature, 1)]
    vectors, cursor = (ROOT / VECTORS).read_bytes(), 0
    while cursor < len(vectors):
        header = vectors[cursor:cursor + 67]
        size = int.from_bytes(header[65:67], "big")
        cases.append((header[:32], header[32:64], vectors[cursor + 67:cursor + 67 + size], header[64]))
        cursor += 67 + size

    checked = 0
    for key, message, signature, verdict in cases:
        if machine(key, message, signature) != verdict:
            raise SystemExit("The interpreter disagrees with a native verdict")
        checked += 1
        if verdict:
            # One damaged copy per region of the signature, and of the key and the message.
            for at in (0, 16, 200, 4239, 4240, 4243, 4244, 5300, 5396, 7739):
                damaged = bytearray(signature)
                damaged[at] ^= 1 << (at % 8)
                trials = [(key, message, bytes(damaged))]
                if at < 32:
                    trials += [(bytes([key[0] ^ 1]) + key[1:], message, signature), (key, message[:-1] + bytes([message[-1] ^ 1]), signature)]
                for trial in trials:
                    if machine(*trial) != reference(*trial):
                        raise SystemExit(f"The interpreter disagrees with the reference at byte {at}")
                    checked += 1
    print(f"The EVM interpreter, run concretely, agrees with the native verdicts and the reference on {checked} calls.")
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("suites", nargs="*", default=["interpreter", "source", "bytecode", "unrolled", "verity"])
    parser.add_argument("--every", type=int, default=12, help="mutate every n-th PUSH of the runtime (default 12)")
    args = parser.parse_args()
    sys.path.insert(0, str(FORMAL))
    failed = False
    for suite in args.suites:
        failed |= {"interpreter": interpreter, "source": source, "verity": verity,
                   "unrolled": lambda: source(
                       UNROLLED_SOURCE, UNROLLED_MUTANTS,
                       ("lean_sphincs_unrolled_yul.py", "lean_sphincs_unrolled_bytecode.py"), "unrolled"),
                   "unrolled-bytecode": lambda: bytecode(
                       args.every, UNROLLED_ARTIFACT, "lean_sphincs_unrolled_bytecode.py", UNROLLED_EQUIVALENT_PUSHES),
                   "bytecode": lambda: bytecode(args.every)}[suite]()
    if failed:
        raise SystemExit("A mutant survived")


if __name__ == "__main__":
    main()
