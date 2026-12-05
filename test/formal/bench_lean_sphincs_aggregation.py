"""Measure leanSPHINCS aggregation against direct verification on a local Nitro chain.

For each batch size, real Kernel accounts send one operation each through the real
EntryPoint: once with compact signatures and one aggregate proof checked by the Stylus
backend, and once with each operation carrying its own signature. Records proving time,
proof size, gas and the bytes an operator has to publish.

Same requirements as run_lean_sphincs_nitro.py, and the same environment variables.
Appends to test/formal/lean_sphincs_aggregation_bench.json after every batch size.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from check_lean_sphincs_aggregate_backend import ROOT, build, pinned, request, scripts
import run_lean_sphincs_nitro as nitro

SCRIPT = "test/integration/LeanSphincsNitro.s.sol:LeanSphincsAggregationBench"
RESULT = ROOT / "test/formal/lean_sphincs_aggregation_bench.json"
# A direct batch has to fit one transaction: a signature is 7,740 bytes.
MAX_DIRECT = 8


def send(to, calldata):
    receipt = json.loads(nitro.cast(
        "send", "--json", "--rpc-url", nitro.RPC, "--private-key", nitro.DEV_KEY, "--gas-limit", "32000000", to, calldata,
    ))
    if receipt["status"] != "0x1":
        raise SystemExit(f"reverted: {receipt['transactionHash']}")
    return int(receipt["gasUsed"], 16)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sizes", type=int, nargs="+", help="Batch sizes, in increasing order")
    parser.add_argument("--project", type=Path, default=ROOT, help="Checkout of project-sphincs at the pinned revision")
    args = parser.parse_args()
    project = args.project.resolve()
    pinned(project)
    nitro.SCRIPT = SCRIPT
    prover, exporter = build(project)
    env = os.environ | {"NITRO_RPC_URL": nitro.RPC}

    seeds = ["0x" + hashlib.sha256(b"lean-sphincs-bench-%d" % i).hexdigest() for i in range(max(args.sizes))]
    keys = [request(prover, "public-key", {"seed": seed})["publicKey"] for seed in seeds]
    seed_of = dict(zip(keys, seeds))
    deployment = nitro.forge_script(
        "deploy(bytes32[],address,address)", "[" + ",".join(keys) + "]",
        os.environ["NITRO_DIRECT_VERIFIER"], os.environ["NITRO_AGGREGATE_VERIFIER"], broadcast=True,
    )["deployment"]

    def signed(count):
        """One signature per account over its next operation, in account order."""
        batch = nitro.forge_script("batch(bytes,uint256,bytes)", deployment, str(count), "0x")
        digests = bytes.fromhex(batch["digests"][2:])
        return batch, [
            {"publicKey": key, "digest": "0x" + digests[32 * i:32 * i + 32].hex(),
             "signature": request(prover, "sign", {"seed": seed_of[key], "digest": "0x" + digests[32 * i:32 * i + 32].hex()})["signature"]}
            for i, key in enumerate(keys[:count])
        ]

    results = []
    for count in args.sizes:
        batch, signatures = signed(count)
        row = {"operations": count}

        # Each operation verified on its own.
        direct = signatures[:min(count, MAX_DIRECT)]
        calldata = nitro.forge_script(
            "direct(bytes,bytes[])", deployment, "[" + ",".join(s["signature"] for s in direct) + "]")["handleOps"]
        gas = send(batch["entryPoint"], calldata)
        row["direct"] = {
            "operationsMeasured": len(direct),
            "gasPerOperation": gas // len(direct),
            "calldataBytesPerOperation": (len(calldata) - 2) // 2 // len(direct),
        }
        if count == args.sizes[0]:
            one = signatures[0]
            for name, verifier in (("stylus", os.environ["NITRO_DIRECT_VERIFIER"]), ("evm", batch["evmVerifier"])):
                row["direct"][f"{name}VerifyGas"] = int(nitro.cast(
                    "estimate", "--rpc-url", nitro.RPC, verifier, "verify(bytes32,bytes32,bytes)(bool)",
                    one["publicKey"], one["digest"], one["signature"]))

        # The same accounts' next operations under one proof.
        batch, signatures = signed(count)
        started = time.time()
        native = request(prover, "prove", {"signatures": sorted(signatures, key=lambda s: (s["publicKey"], s["digest"]))})
        proving = time.time() - started
        if native["claims"] != batch["claims"]:
            raise SystemExit("The proved claims are not the claims the accounts make")
        augmented = request(exporter, "augment", {"claims": native["claims"], "proof": native["proof"]})
        staged = json.loads(subprocess.run(
            ["python3", f"{scripts(project)}/stage-proof.py"], cwd=project, env=env, check=True, capture_output=True, text=True,
            input=json.dumps({"claims": augmented["claims"], "proof": augmented["proof"]}),
        ).stdout)
        calldata = nitro.forge_script("batch(bytes,uint256,bytes)", deployment, str(count), staged["proof"])["aggregated"]
        gas = send(batch["entryPoint"], calldata)
        row["aggregated"] = {
            "provingSeconds": round(proving, 1),
            "nativeProofBytes": augmented["nativeBytes"],
            "proofBytes": augmented["proofBytes"],
            "stagingTransactions": len(staged["transactions"]),
            "stagingGas": staged["stagingGas"],
            "handleAggregatedOpsGas": gas,
            "handleAggregatedOpsCalldataBytes": (len(calldata) - 2) // 2,
        }
        results.append(row)
        RESULT.write_text(json.dumps({
            "chainId": 412346,
            "client": nitro.rpc("web3_clientVersion")["result"],
            "prover": {"cpus": os.cpu_count(), "machine": " ".join(os.uname()[i] for i in (0, 4))},
            "rows": results,
        }, indent=2) + "\n")
        print(json.dumps(row), flush=True)


if __name__ == "__main__":
    main()
