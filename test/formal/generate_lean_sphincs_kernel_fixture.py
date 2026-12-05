"""Regenerate the fixtures of test/integration/LeanSphincsKernelAggregate.t.sol.

    kernel <checkout>   Kernel creation code, compiled by the pinned checkout's own settings.
    proof [checkout]    A real aggregate proof for the claims the Kernel accounts make,
                        accepted by the Stylus backend's Rust core.

`kernel` takes a checkout of zerodevapp/kernel at the revision in upstream.lock. `proof` uses
the crates in stylus/, or a checkout of zerodevapp/project-sphincs at the pinned revision.
The seeds below are public test seeds.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess

from check_lean_sphincs_aggregate_backend import ROOT, build, pinned, prove_and_check, request

SEEDS = ["0x" + "5a" * 32, "0x" + "a5" * 32]
FIXTURE = ROOT / "test/fixtures/lean_sphincs_kernel_aggregate.bin"
TEST = "test/integration/LeanSphincsKernelAggregate.t.sol"


def kernel(checkout):
    reference = json.loads((ROOT / "upstream.lock").read_text())["aggregate_integration_reference"]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    if revision != reference["kernel_revision"]:
        raise ValueError(f"Expected Kernel at {reference['kernel_revision']}, got {revision}")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=checkout, check=True)
    subprocess.run(["forge", "build", "--skip", "test", "--skip", "script"], cwd=checkout, check=True)
    for name in ("KernelUUPS", "KernelFactory"):
        bytecode = json.loads((checkout / f"out/{name}.sol/{name}.json").read_text())["bytecode"]
        if bytecode["linkReferences"]:
            raise ValueError(f"{name} needs linking")
        (ROOT / f"test/fixtures/kernel/{name}.hex").write_text(bytecode["object"].removeprefix("0x"))


def claims_on_chain():
    """The statement the aggregator derives from the accounts' operations, as the test logs it."""
    output = subprocess.run(
        ["forge", "test", "--match-path", TEST, "--match-contract", "Solc", "--match-test", "test_LogClaims", "-vv"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    (statement,) = set(re.findall(r"claims 0x([0-9a-f]{256})\b", output))
    return bytes.fromhex(statement)


def proof(project):
    reference = pinned(project)
    prover, _ = build(project)
    keys = {request(prover, "public-key", {"seed": seed})["publicKey"]: seed for seed in SEEDS}
    # The accounts install the keys found in the fixture, and their addresses, and so the
    # digests, depend on those keys: write the keys first, then ask the test for the claims.
    FIXTURE.write_bytes(b"".join(bytes.fromhex(key.removeprefix("0x")) + bytes(32) for key in sorted(keys)))
    statement = claims_on_chain()
    signatures = []
    for record in (statement[:64], statement[64:]):
        key, digest = "0x" + record[:32].hex(), "0x" + record[32:].hex()
        signature = request(prover, "sign", {"seed": keys[key], "digest": digest})["signature"]
        signatures.append({"publicKey": key, "digest": digest, "signature": signature})
    claims, accepted = prove_and_check(project, reference, signatures)
    if claims != statement:
        raise ValueError("The proved claims are not the claims the accounts make")
    FIXTURE.write_bytes(claims + accepted)
    print(f"Wrote {FIXTURE.relative_to(ROOT)}: 2 claims and a {len(accepted)}-byte proof.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("fixture", choices=("kernel", "proof"))
    parser.add_argument("checkout", type=Path, nargs="?", default=ROOT)
    args = parser.parse_args()
    {"kernel": kernel, "proof": proof}[args.fixture](args.checkout.resolve())


if __name__ == "__main__":
    main()
