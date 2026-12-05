"""Submit a direct leanSPHINCS user operation to a real bundler.

Starts a local Anvil chain under Ethereum's rules, deploys the EntryPoint, Kernel and the
Solidity verifier, and runs the Alto bundler from a built checkout against it. Sends one
operation of a Kernel account with a leanSPHINCS root validator through
`eth_sendUserOperation`, and reports what the bundler does with it.

This is the private-bundler path: Alto with `--safe-mode false`, its defaults otherwise. The
canonical mempool's rules are ERC-7562's, and the size rule among them (LIM-010) is checked
against the same operation here by measuring it.

    python3 test/formal/bundler_admission_lean_sphincs.py /path/to/alto

Writes test/formal/bench/bundler.json.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from bench_lean_sphincs import ANVIL_FORK, KEYS, SCRIPT, Chain
from check_lean_sphincs_aggregate_backend import ROOT, build, request

ANVIL_PORT, ALTO_PORT = 18557, 14337
# Anvil's second and third accounts: the bundler's executor and utility wallets.
EXECUTOR = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
UTILITY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
USER_OP_TYPEHASH = "LeanSphincsUserOperationV1(bytes32 userOpHash)"
MAX_USEROP_SIZE, MAX_VERIFICATION_GAS = 8192, 500_000
PACKED = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"


def bundler(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    with urlopen(Request(f"http://127.0.0.1:{ALTO_PORT}/rpc", body, {"content-type": "application/json"}), timeout=120) as response:
        return json.loads(response.read())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("alto", type=Path, help="A built checkout of pimlicolabs/alto")
    parser.add_argument("--verifier", choices=("solidity", "solidityUnrolled"), default="solidityUnrolled")
    args = parser.parse_args()
    alto, kind = args.alto.resolve(), {"solidity": 0, "solidityUnrolled": 3}[args.verifier]
    prover, _ = build(ROOT)
    cast = Chain.cast
    anvil = subprocess.Popen(["anvil", "--hardfork", ANVIL_FORK, "--port", str(ANVIL_PORT), "--silent"], stdout=subprocess.DEVNULL)
    node = None
    try:
        chain = Chain("anvil", f"http://127.0.0.1:{ANVIL_PORT}")
        for _ in range(50):
            try:
                chain.rpc("eth_chainId")
                break
            except OSError:
                time.sleep(0.2)
        zero = "0x" + "00" * 20
        logged = chain.script("deploy(address,address)", zero, zero, broadcast=True)
        deployment, entry_point = logged["deployment"], logged["entryPoint"]
        seed = "0x" + hashlib.sha256(b"lean-sphincs-bench-0").hexdigest()
        key = request(prover, "public-key", {"seed": seed})["publicKey"]
        chain.script("provision(bytes,uint256,bytes32[],uint256)", deployment, str(kind), f"[{key}]", "7", broadcast=True)

        # The account, as the factory names it, and one call of counter.add(1) through Kernel.
        fields = cast("abi-decode", "--input", "f(address,address,address,address,address,address,address,address[4],address)", deployment).split("\n")
        factory, counter, validator = fields[1], fields[2], fields[7].strip("[]").split(",")[kind].strip()
        sender = cast("call", "--rpc-url", chain.url, factory, "getAddress((uint256,address,bytes,bytes)[],uint256)(address)",
                      f"[(1,{validator},{key},0x)]", "7")
        add = cast("calldata", "add(uint256)", "1")
        call_data = cast("calldata", "execute(bytes32,bytes)", "0x" + "00" * 32, counter + (32 * "00") + add[2:])
        nonce = int(cast("call", "--rpc-url", chain.url, entry_point, "getNonce(address,uint192)(uint256)", sender, "0").split()[0])

        gas_price = int(chain.rpc("eth_gasPrice")["result"], 16)
        limits = {"verificationGasLimit": 450_000, "callGasLimit": 90_000, "preVerificationGas": 250_000,
                  "maxFeePerGas": 4 * gas_price, "maxPriorityFeePerGas": gas_price}

        def packed(signature):
            account_gas = "0x" + (limits["verificationGasLimit"] << 128 | limits["callGasLimit"]).to_bytes(32, "big").hex()
            fees = "0x" + (limits["maxPriorityFeePerGas"] << 128 | limits["maxFeePerGas"]).to_bytes(32, "big").hex()
            return f"({sender},{nonce},0x,{call_data},{account_gas},{limits['preVerificationGas']},{fees},0x,{signature})"

        op_hash = cast("call", "--rpc-url", chain.url, entry_point, f"getUserOpHash({PACKED})(bytes32)", packed("0x"))
        digest = cast("keccak", cast("abi-encode", "f(bytes32,bytes32)", cast("keccak", USER_OP_TYPEHASH), op_hash))
        signature = request(prover, "sign", {"seed": seed, "digest": digest})["signature"]
        envelope = "0x4c010100" + key[2:] + signature[2:]

        # What ERC-7562 measures: the packed, ABI-encoded operation.
        size = (len(cast("abi-encode", f"f({PACKED})", packed(envelope))) - 2) // 2 - 32
        results = {
            "chain": {"client": chain.rpc("web3_clientVersion")["result"], "hardFork": ANVIL_FORK},
            "operation": {"sender": sender, "packedBytes": size, "signatureEnvelopeBytes": (len(envelope) - 2) // 2, **limits},
            "canonicalMempool": {
                "rule": "ERC-7562 LIM-010: a packed, ABI-encoded UserOperation MUST not exceed 8192 bytes",
                "packedBytes": size, "limit": MAX_USEROP_SIZE, "admitted": size <= MAX_USEROP_SIZE,
                "verificationGasLimit": limits["verificationGasLimit"], "verificationGasMaximum": MAX_VERIFICATION_GAS,
                "how": "measured on the operation the bundler below accepted; no canonical-mempool bundler was run",
            },
        }

        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=alto, text=True).strip()
        log = tempfile.NamedTemporaryFile("w", prefix="alto-", suffix=".log", delete=False)
        node = subprocess.Popen([
            "node", "src/esm/cli/alto.js", "run", "--network-name", "local", "--rpc-url", chain.url, "--port", str(ALTO_PORT),
            "--entrypoints", entry_point, "--v9-executor-private-keys", EXECUTOR, "--utility-private-key", UTILITY,
            "--safe-mode", "false", "--deploy-simulations-contract", "true", "--min-executor-balance", "1000000000000000000",
            "--max-bundle-wait", "3", "--block-time", "1000", "--log-level", "info",
        ], cwd=alto, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(120):
            try:
                if "result" in bundler("eth_supportedEntryPoints"):
                    break
            except OSError:
                pass
            time.sleep(0.5)
        else:
            raise SystemExit(f"Alto did not start; see {log.name}")

        operation = {
            "sender": sender, "nonce": hex(nonce), "callData": call_data, "signature": envelope,
            **{name: hex(value) for name, value in limits.items()},
        }
        # What the bundler itself would ask for, before it sees the operation.
        estimate = bundler("eth_estimateUserOperationGas", operation, entry_point)
        sent = bundler("eth_sendUserOperation", operation, entry_point)
        private = {"bundler": "pimlicolabs/alto", "revision": revision, "safeMode": False,
                   "bundlerEstimate": {name: int(value, 16) for name, value in estimate.get("result", {}).items()} or estimate,
                   "sendUserOperation": sent}
        if "result" in sent:
            for _ in range(60):
                receipt = bundler("eth_getUserOperationReceipt", sent["result"]).get("result")
                if receipt:
                    private["included"] = {
                        "success": receipt["success"], "actualGasUsed": int(receipt["actualGasUsed"], 16),
                        "transactionHash": receipt["receipt"]["transactionHash"],
                        "transactionGasUsed": int(receipt["receipt"]["gasUsed"], 16),
                    }
                    break
                time.sleep(1)
            total = cast("call", "--rpc-url", chain.url, counter, "total(address)(uint256)", sender).split()[0]
            private["counterAfter"] = int(total)
        results["privateBundler"] = private
        path = ROOT / "test/formal/bench/bundler.json"
        everything = json.loads(path.read_text()) if path.exists() else {}
        everything[args.verifier] = results
        path.write_text(json.dumps(everything, indent=1) + "\n")
        print(json.dumps({"canonical": results["canonicalMempool"]["admitted"], "private": private.get("included", sent)}, indent=1))
    finally:
        if node:
            node.terminate()
        anvil.terminate()


if __name__ == "__main__":
    main()
