#!/usr/bin/env python3
"""Publish an authenticated proof envelope in immutable code on local Nitro."""
import json
import os
import subprocess
import sys
from urllib.parse import urlsplit

CHUNK_BYTES = 24_575
MAX_PROOF_BYTES = 1_048_576
DEV_KEY = "0x" + "03".zfill(64)


def run_cast(*arguments, data=None):
    return subprocess.run(
        ["cast", *arguments], input=data, capture_output=True, text=True, check=True
    ).stdout.strip()


def initcode(chunk):
    # Store STOP followed by the opaque proof bytes. Calling the contract cannot change it.
    code = b"\x00" + chunk
    size = len(code).to_bytes(4, "big")
    return "0x" + (b"\x63" + size + b"\x60\x12\x60\x00\x39\x63" + size + b"\x60\x00\xf3" + code).hex()


def main():
    rpc = os.getenv("NITRO_RPC_URL", "http://127.0.0.1:18549")
    if urlsplit(rpc).hostname != "127.0.0.1" or run_cast("chain-id", "--rpc-url", rpc) != "412346":
        raise ValueError("proof staging requires the local Nitro development chain (412346)")
    document = json.loads(sys.stdin.read(2 * MAX_PROOF_BYTES + 64_000))
    encoded = document["proof"]
    if not encoded.startswith("0x") or len(encoded) > 2 + 2 * MAX_PROOF_BYTES:
        raise ValueError("proof envelope must be 0x-prefixed and at most 1 MiB")
    proof = bytes.fromhex(encoded[2:])
    if not proof.startswith(b"LVO1"):
        raise ValueError("expected an LVO1 proof envelope")

    addresses, receipts, total = [], [], 0
    for start in range(0, len(proof), CHUNK_BYTES):
        data = initcode(proof[start : start + CHUNK_BYTES])
        receipt = json.loads(run_cast("send", "--json", "--rpc-url", rpc, "--private-key", DEV_KEY, "--create", data))
        if receipt["status"] != "0x1":
            raise RuntimeError("a proof data deployment reverted")
        receipts.append(receipt["transactionHash"])
        total += int(receipt["gasUsed"], 16)
        address = bytes.fromhex(receipt["contractAddress"][2:])
        if len(address) != 20:
            raise RuntimeError("unexpected contract address")
        addresses.append(address)

    digest = bytes.fromhex(run_cast("keccak", data=encoded)[2:])
    return {
        "claims": document["claims"],
        "proof": "0x" + (b"LVC1" + len(proof).to_bytes(4, "little") + digest + b"".join(addresses)).hex(),
        "proofBytes": len(proof),
        "stagingGas": total,
        "transactions": receipts,
    }


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or error.stdout or "cast failed")
    except (KeyError, ValueError, RuntimeError, TypeError) as error:
        sys.exit(str(error))
