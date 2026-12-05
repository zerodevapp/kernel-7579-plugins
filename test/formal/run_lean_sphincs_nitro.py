"""Run the Kernel aggregate case against the Stylus backend on a local Nitro chain.

Deploys the pinned Stylus verifiers, this repository's aggregator and modules, the real
EntryPoint and two real Kernel accounts. Proves the two claims the accounts make, stages the
proof in contract code as the backend's chunk transport expects, and sends the batch through
`handleAggregatedOps`. Before that, batches that must be rejected are tried with `eth_call`.
Writes what ran to test/formal/lean_sphincs_nitro_run.json.

Needs a local Nitro development chain (412346) at NITRO_RPC_URL, as started by
stylus/scripts/nitro-local.sh, with cast, forge and cargo-stylus on PATH. Builds from the
crates in stylus/, or from a checkout of project-sphincs at the pinned revision if given one.
Set NITRO_DIRECT_VERIFIER and NITRO_AGGREGATE_VERIFIER to reuse deployed verifiers.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.request import Request, urlopen

from check_lean_sphincs_aggregate_backend import ROOT, build, pinned, prove_and_check, request, scripts
from generate_lean_sphincs_kernel_fixture import SEEDS

RPC = os.environ.get("NITRO_RPC_URL", "http://127.0.0.1:18549")
# The public development key the Nitro dev chain funds.
DEV_KEY = "0x" + "03".zfill(64)
SCRIPT = "test/integration/LeanSphincsNitro.s.sol:LeanSphincsNitro"
RESULT = ROOT / "test/formal/lean_sphincs_nitro_run.json"


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    with urlopen(Request(RPC, body, {"content-type": "application/json"}), timeout=600) as response:
        return json.loads(response.read())


def cast(*arguments):
    return subprocess.check_output(["cast", *arguments], text=True).strip()


def forge_script(signature, *arguments, broadcast=False):
    command = ["forge", "script", SCRIPT, "--rpc-url", RPC, "--sig", signature, *arguments]
    if broadcast:
        command += ["--broadcast", "--private-key", DEV_KEY, "--slow"]
    output = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if output.returncode:
        raise SystemExit(output.stdout + output.stderr)
    return dict(re.findall(r"^\s*(\w+) (0x[0-9a-fA-F]*)$", output.stdout, re.MULTILINE))


def code_hash(address):
    return cast("keccak", rpc("eth_getCode", address, "latest")["result"])


def rejected(sender, entry_point, calldata, error, reason=""):
    """`eth_call` must revert with `error`, and with `reason` in its data."""
    answer = rpc("eth_call", {"from": sender, "to": entry_point, "data": calldata, "gas": hex(30_000_000)}, "latest")
    data = answer.get("error", {}).get("data", "")
    if not data.startswith(cast("sig", error)) or reason.encode().hex() not in data:
        raise SystemExit(f"Expected {error} {reason}, got {answer}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("project", type=Path, nargs="?", default=ROOT, help="Checkout of project-sphincs at the revision in upstream.lock")
    project = parser.parse_args().project.resolve()
    reference = pinned(project)
    if not RPC.startswith("http://127.0.0.1:") or cast("chain-id", "--rpc-url", RPC) != "412346":
        raise SystemExit("This run requires a local Nitro development chain (412346)")
    sender = cast("wallet", "address", "--private-key", DEV_KEY)
    env = os.environ | {"NITRO_RPC_URL": RPC}

    def project_script(*command):
        return subprocess.run(command, cwd=project, env=env, check=True, capture_output=True, text=True).stdout.strip()

    # The pinned Stylus verifiers.
    verifiers = {}
    for name, variable in (("direct-verifier", "NITRO_DIRECT_VERIFIER"), ("aggregate-verifier", "NITRO_AGGREGATE_VERIFIER")):
        if variable not in os.environ:
            if not verifiers:
                if project != ROOT:
                    project_script("bash", "scripts/bootstrap.sh", "stylus")
                project_script("bash", f"{scripts(project)}/setup-aggregate-local.sh")
            os.environ[variable] = project_script("bash", f"{scripts(project)}/deploy.sh", name)
        # The reproducible build of stylus/scripts/build-wasm.sh, or project-sphincs's plain one.
        wasm = max((project / "stylus" / name / "target").glob("**/wasm32-unknown-unknown/release/*.wasm"),
                   key=lambda path: path.stat().st_mtime)
        verifiers[name] = {
            "address": os.environ[variable],
            "codeKeccak256": code_hash(os.environ[variable]),
            "wasmSha256": hashlib.sha256(wasm.read_bytes()).hexdigest(),
        }

    # Kernel, the EntryPoint, the aggregator and the modules.
    prover, _ = build(project)
    keys = {request(prover, "public-key", {"seed": seed})["publicKey"]: seed for seed in SEEDS}
    deployment = forge_script(
        "deploy(bytes32,bytes32,address,address)", *sorted(keys),
        verifiers["direct-verifier"]["address"], verifiers["aggregate-verifier"]["address"], broadcast=True,
    )["deployment"]

    # What was deployed is what this repository and the pinned Kernel build.
    bound = forge_script(
        "binding(bytes,address,address,address)", deployment,
        verifiers["direct-verifier"]["address"], verifiers["aggregate-verifier"]["address"], sender,
    )["bound"]

    # A proof of exactly the claims the accounts make, accepted by the backend's Rust core.
    statement = bytes.fromhex(forge_script("calls(bytes,bytes)", deployment, "0x")["claims"][2:])
    signatures = []
    for record in (statement[:64], statement[64:]):
        key, digest = "0x" + record[:32].hex(), "0x" + record[32:].hex()
        signature = request(prover, "sign", {"seed": keys[key], "digest": digest})["signature"]
        signatures.append({"publicKey": key, "digest": digest, "signature": signature})
    claims, proof = prove_and_check(project, reference, signatures)
    if claims != statement:
        raise SystemExit("The proved claims are not the claims the accounts make")

    # Chunk transport: the proof goes into contract code, and the batch carries its locator.
    staged = json.loads(subprocess.run(
        ["python3", f"{scripts(project)}/stage-proof.py"], cwd=project, env=env, check=True, capture_output=True, text=True,
        input=json.dumps({"claims": "0x" + claims.hex(), "proof": "0x" + proof.hex()}),
    ).stdout)
    locator = staged["proof"]
    calls = forge_script("calls(bytes,bytes)", deployment, locator)
    entry_point = calls["entryPoint"]

    def total(account):
        return int(cast("call", "--rpc-url", RPC, calls["counter"], "total(address)(uint256)", calls[account]).split()[0])

    # A locator naming the same chunks with another proof hash.
    forged = locator[:18] + ("0" if locator[18] != "0" else "1") + locator[19:]
    rejections = {
        "compact signatures through handleOps": rejected(
            sender, entry_point, calls["handleOps"], "FailedOp(uint256,string)", "AA24 signature error"),
        "policy denial with matching claims": rejected(
            sender, entry_point, calls["policyDenied"], "FailedOp(uint256,string)", "AA24 signature error"),
        "changed operation": rejected(
            sender, entry_point, calls["changedOperation"], "SignatureValidationFailed(address)"),
        "part of the batch": rejected(
            sender, entry_point, calls["partOfTheBatch"], "SignatureValidationFailed(address)"),
        "locator with another proof hash": rejected(
            sender, entry_point, forge_script("calls(bytes,bytes)", deployment, forged)["aggregated"],
            "SignatureValidationFailed(address)"),
    }
    if (total("rootAccount"), total("permissionAccount")) != (0, 0):
        raise SystemExit("The accounts acted before the batch")

    receipt = json.loads(cast(
        "send", "--json", "--rpc-url", RPC, "--private-key", DEV_KEY, "--gas-limit", "30000000",
        entry_point, calls["aggregated"],
    ))
    if receipt["status"] != "0x1" or (total("rootAccount"), total("permissionAccount")) != (1, 2):
        raise SystemExit(f"The batch did not execute: {receipt}")
    rejections["consumed nonce"] = rejected(
        sender, entry_point, calls["aggregated"], "FailedOp(uint256,string)", "AA25 invalid account nonce")

    RESULT.write_text(json.dumps({
        "chainId": 412346,
        "client": rpc("web3_clientVersion")["result"],
        "arbOSVersion": cast("call", "--rpc-url", RPC, "0x" + "64".zfill(40), "arbOSVersion()(uint256)").split()[0],
        "projectSphincs": reference["revision"],
        "builtFrom": "stylus/ in this repository" if project == ROOT else "a project-sphincs checkout",
        "kernel": reference["kernel_revision"],
        "guestIv": reference["guest_iv"],
        "guestWhirRoot": reference["guest_whir_root"],
        "verifiers": verifiers,
        "contracts": {name: calls[name] for name in ("entryPoint", "aggregator", "counter", "rootAccount", "permissionAccount")}
        | {"aggregatorCodeKeccak256": code_hash(calls["aggregator"]), "kernelAccountCodeKeccak256": code_hash(calls["rootAccount"])},
        "kernelImplementationAndAggregatorCodeHashes": bound,
        "claims": "0x" + claims.hex(),
        "proof": {"bytes": len(proof), "sha256": hashlib.sha256(proof).hexdigest(), "locator": locator,
                  "stagingTransactions": staged["transactions"], "stagingGas": staged["stagingGas"]},
        "rejectedByEthCall": rejections,
        "handleAggregatedOps": {key: receipt[key] for key in ("transactionHash", "blockNumber", "gasUsed", "status")},
        "totalsAfter": {"rootAccount": 1, "permissionAccount": 2},
    }, indent=2) + "\n")
    print(f"Executed through handleAggregatedOps in {receipt['transactionHash']}; wrote {RESULT.relative_to(ROOT)}.")


if __name__ == "__main__":
    main()
