"""Run a real two-claim leanVM proof through the Stylus backend's Rust core.

Uses the crates in stylus/. Given a checkout of project-sphincs at the revision in
upstream.lock, uses that instead and checks that stylus/ is a copy of it.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import tomllib


ROOT = Path(__file__).resolve().parents[2]


def fixture_claims():
    fixture = (ROOT / "test/fixtures/lean_sphincs_reference_cases.bin").read_bytes()
    entries = []
    cursor = 0
    while cursor < len(fixture):
        header = fixture[cursor:cursor + 67]
        length = int.from_bytes(header[65:67], "big")
        cursor += 67
        signature = fixture[cursor:cursor + length]
        cursor += length
        if header[64] != 1 or length != 7740:
            continue
        public_key = "0x" + header[:32].hex()
        if entries and entries[0]["publicKey"][:-2] == public_key[:-2]:
            continue  # A change to the last key byte must preserve record order.
        entries.append({"publicKey": public_key, "digest": "0x" + header[32:64].hex(), "signature": "0x" + signature.hex()})
        if len(entries) == 2:
            return entries
    raise ValueError("Expected two valid native vectors under distinct public keys")


def request(binary, command, payload):
    result = subprocess.run([binary, command], input=json.dumps(payload), capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def scripts(project):
    """Where the Stylus scripts are: this repository keeps them beside the crates."""
    return "stylus/scripts" if project == ROOT else "scripts/stylus"


def pinned(project):
    reference = json.loads((ROOT / "upstream.lock").read_text())["aggregate_integration_reference"]
    if project == ROOT:
        return reference
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=project, text=True).strip()
    if revision != reference["revision"]:
        raise ValueError(f"Expected the pinned aggregate backend revision {reference['revision']}, got {revision}")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=project, check=True)
    check_copy(project)
    return reference


def build(project):
    """Build the native prover and the guest-opening exporter."""
    if project != ROOT:
        subprocess.run(["bash", "scripts/bootstrap.sh", "crypto"], cwd=project, check=True)
    subprocess.run(["bash", f"{scripts(project)}/prepare-verifier.sh"], cwd=project, check=True)
    native = project / ("stylus/native" if project == ROOT else ".")
    subprocess.run(["cargo", "build", "--locked", "--release", "--bin", "sphincs"], cwd=native, check=True)
    exporter = project / "stylus/guest-export"
    subprocess.run(["cargo", "build", "--manifest-path", exporter / "Cargo.toml", "--locked", "--release"], cwd=project, check=True)
    return native / "target/release/sphincs", exporter / "target/release/lean-sphincs-stylus-guest-export"


def check_copy(project):
    """The Stylus crates in this repository are the pinned checkout's, byte for byte."""
    files = subprocess.check_output(["git", "ls-files", "stylus"], cwd=project, text=True).split()
    pairs = [(name, name) for name in files] + [
        (f"stylus/native/{name}", f"crates/native/{name}") for name in ("src/lib.rs", "src/main.rs")
    ] + [("stylus/native/Cargo.lock", "Cargo.lock"), ("stylus/native/rust-toolchain.toml", "rust-toolchain.toml")]
    different = [here for here, there in pairs if (ROOT / here).read_bytes() != (project / there).read_bytes()]
    if not files or different:
        raise ValueError(f"stylus/ differs from the pinned project-sphincs: {different}")


def check_guest(project, reference, exporter):
    """The backend's constants are the pinned guest: its IV, and the WHIR root of its bytecode.

    The exporter derives the root from leanVM's guest and refuses a guest with another IV."""
    source = (project / reference["backend"] / "src/statement.rs").read_text()
    for constant, expected in (("GUEST_IV", reference["guest_iv"]), ("GUEST_WHIR_ROOT", reference["guest_whir_root"])):
        body = source.split(f"pub const {constant}: [u8; 32] = [")[1].split("];")[0]
        if "".join(re.findall(r"0x([0-9a-f]{2})", body)) != expected:
            raise ValueError(f"The backend's {constant} differs from upstream.lock")
    derived = subprocess.check_output([exporter, "commitment"], cwd=project, text=True).strip()
    if derived != "0x" + reference["guest_whir_root"]:
        raise ValueError(f"The pinned guest commits to {derived}")


def prove_and_check(project, reference, signatures):
    """Prove two signed claims, then run the proof through the Stylus backend's Rust core.

    Returns the claims and the proof exactly as the backend accepted them."""
    prover, exporter = build(project)
    check_guest(project, reference, exporter)
    native = request(prover, "prove", {"signatures": signatures, "threads": 2})
    proof = {field: native[field] for field in ("claims", "proof")}
    if request(prover, "verify-proof", proof) != {"valid": True}:
        raise ValueError("Native prover produced an invalid proof")
    augmented = request(exporter, "augment", proof)
    if augmented["claims"] != proof["claims"]:
        raise ValueError("The opening exporter changed the signed claims")

    backend = project / reference["backend"]
    toolchain = tomllib.loads((backend / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    vectors = {field: bytes.fromhex(augmented[field].removeprefix("0x")) for field in ("claims", "proof")}
    # Work in a disposable copy so the test can call the backend's private Rust
    # verifier without changing either the pinned checkout or its public ABI.
    with TemporaryDirectory(prefix="lean-sphincs-backend-") as directory:
        work = Path(directory)
        crate = work / reference["backend"]
        shutil.copytree(backend, crate, ignore=shutil.ignore_patterns("target"))
        (work / ".local").mkdir()
        (work / ".local/stylus-verifier").symlink_to(project / ".local/stylus-verifier", target_is_directory=True)
        with (crate / "src/lib.rs").open("a") as source:
            source.write("\n" + Path(__file__).with_name("LeanSphincsAggregateBackendHost.rs").read_text())
        for field, content in vectors.items():
            (work / f"{field}.bin").write_bytes(content)
        env = os.environ | {"LEAN_SPHINCS_HOST_TEST_VECTORS": str(work), "CARGO_TARGET_DIR": str(backend / "target")}
        subprocess.run(["cargo", "+" + toolchain, "test", "--locked", "native_claim_binding"], cwd=crate, env=env, check=True)
    return vectors["claims"], vectors["proof"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path, nargs="?", default=ROOT, help="Checkout of project-sphincs at the revision in upstream.lock")
    project = parser.parse_args().project.resolve()
    prove_and_check(project, pinned(project), fixture_claims())


if __name__ == "__main__":
    main()
