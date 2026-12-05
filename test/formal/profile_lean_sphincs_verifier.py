"""Where LeanSphincsVerifierEVM spends its gas on one valid signature.

Runs `verify` as a transaction on a local Anvil chain and adds up the gas of every executed
instruction, by opcode and by whether memory grew. Prints the totals. Takes the artifact to
profile, so a changed verifier can be compared with the committed one.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import time
from urllib.request import Request, urlopen

from check_lean_sphincs_aggregate_backend import ROOT, build, request

PORT = 18556
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
URL = f"http://127.0.0.1:{PORT}"
GROUPS = {
    "hashing": {"KECCAK256"},
    "memory writes and reads": {"MSTORE", "MLOAD", "MSTORE8"},
    "calldata reads": {"CALLDATALOAD", "CALLDATASIZE", "CALLDATACOPY"},
    "jumps": {"JUMP", "JUMPI", "JUMPDEST"},
    "arithmetic and logic": {"ADD", "SUB", "MUL", "DIV", "AND", "OR", "XOR", "NOT", "SHL", "SHR", "LT", "GT", "SLT", "EQ", "ISZERO"},
}


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    with urlopen(Request(URL, body, {"content-type": "application/json"}), timeout=600) as response:
        return json.loads(response.read())["result"]


def cast(*arguments):
    return subprocess.check_output(["cast", *arguments], text=True).strip()


def profile(artifact, prover):
    code = json.loads(Path(artifact).read_text())["bytecode"]["object"]
    seed = "0x" + hashlib.sha256(b"lean-sphincs-bench-0").hexdigest()
    digest = "0x" + hashlib.sha256(b"lean-sphincs-bench-probe").hexdigest()
    key = request(prover, "public-key", {"seed": seed})["publicKey"]
    signature = request(prover, "sign", {"seed": seed, "digest": digest})["signature"]
    verifier = json.loads(cast("send", "--json", "--rpc-url", URL, "--private-key", KEY, "--create", code))["contractAddress"]
    if cast("call", "--rpc-url", URL, verifier, "verify(bytes32,bytes32,bytes)(bool)", key, digest, signature) != "true":
        raise SystemExit("the verifier rejects a valid signature")
    receipt = json.loads(cast(
        "send", "--json", "--rpc-url", URL, "--private-key", KEY, "--gas-limit", "1000000", verifier,
        "verify(bytes32,bytes32,bytes)", key, digest, signature,
    ))
    logs = rpc("debug_traceTransaction", receipt["transactionHash"], {"disableStorage": True, "disableStack": True})["structLogs"]
    by_opcode, counts = Counter(), Counter()
    for step in logs:
        by_opcode[step["op"]] += step["gasCost"]
        counts[step["op"]] += 1
    execution = sum(by_opcode.values())
    print(f"{artifact}")
    print(f"  transaction gas {int(receipt['gasUsed'], 16):,}; execution {execution:,} in {len(logs):,} instructions")
    grouped = {name: sum(by_opcode[op] for op in ops) for name, ops in GROUPS.items()}
    known = set().union(*GROUPS.values())
    grouped["stack: PUSH, DUP, SWAP, POP"] = sum(gas for op, gas in by_opcode.items() if op not in known)
    for name, gas in sorted(grouped.items(), key=lambda item: -item[1]):
        print(f"  {gas:>8,}  {100 * gas / execution:5.1f}%  {name}")
    print("  top opcodes: " + ", ".join(f"{op} {gas:,} ({counts[op]:,})" for op, gas in by_opcode.most_common(8)))
    return execution


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("artifacts", nargs="*", default=["out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json"])
    args = parser.parse_args()
    prover, _ = build(ROOT)
    anvil = subprocess.Popen(["anvil", "--hardfork", "osaka", "--port", str(PORT), "--silent", "--steps-tracing"], stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                rpc("eth_chainId")
                break
            except OSError:
                time.sleep(0.2)
        for artifact in args.artifacts:
            profile(artifact, prover)
    finally:
        anvil.terminate()


if __name__ == "__main__":
    main()
