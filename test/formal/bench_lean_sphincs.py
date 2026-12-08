"""Measure what authorizing Kernel user operations with leanSPHINCS costs.

Real Kernel accounts with a leanSPHINCS root validator send operations through the real
EntryPoint, on one of two targets. Accounts with `ECDSAValidator` do the same, for comparison.

    anvil   A local chain under Ethereum's rules at a pinned hard fork. Solidity verifiers only.
    nitro   A local Nitro development chain (412346) at NITRO_RPC_URL, with the Stylus
            verifiers of stylus/. Solidity direct, Stylus direct, and aggregation.

Parts, chosen with --parts (default: all the target supports):

    verifier   One call to `verify`: its execution alone, and as a transaction.
    validation `account.validateUserOp` for one operation, as the EntryPoint calls it: what
               the validation phase costs with each verifier.
    direct     n accounts, one operation each, through `handleOps` in as many transactions
               as fit, each operation carrying its signature.
    aggregate  The same from an identically prepared second set of accounts, through
               `handleAggregatedOps` with one proof staged in contract code.
    batch      One account, eight calls, one signature.
    projection One operation whose signature is --signature-bytes of incompressible bytes,
               through a validator that accepts it unread: what a signature of that size
               costs before any verification.
    sweep      The prover's four rate settings: proof and envelope size, proving time, and
               the gas the aggregate verifier uses.
    inline     The aggregate proof passed in the transaction itself.
    limit      The largest calldata the node accepts in one transaction (not run by default).

Nitro has no snapshots, so "identically prepared" means two sets of fresh accounts with the
same keys, the same validator, the same first call and no prior state. Each set then sends a
second operation, which is the "active" measurement.

Appends everything it measures, with every receipt, to test/formal/bench/<target>.json.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time
from urllib.request import Request, urlopen

from check_lean_sphincs_aggregate_backend import ROOT, build, request

try:
    import brotli
except ImportError:  # the compressed sizes are then left out
    brotli = None

SCRIPT = "test/integration/LeanSphincsBench.s.sol:LeanSphincsBench"
# The public development key Nitro funds, and the first of Anvil's.
KEYS = {
    "nitro": "0x" + "03".zfill(64),
    "anvil": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
}
ANVIL_PORT, ANVIL_FORK = 18555, "osaka"
# Operations per direct transaction. Ten of them are 84.8 kB of calldata, under the 90,000
# bytes Alto allows a bundle by default and the 95,000 the Arbitrum sequencer allows.
DIRECT_PER_TX = 10
ACCOUNTS_PER_PROVISION = 16
ECDSA = 4  # the account kind with `ECDSAValidator`, for comparison
SIZE_ONLY = 5  # the account kind whose validator accepts any bytes as the signature
CHUNK_BYTES = 24_575


class Chain:
    def __init__(self, target, url):
        self.target, self.url, self.key = target, url, KEYS[target]
        self.sender = self.cast("wallet", "address", "--private-key", self.key)

    def rpc(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
        with urlopen(Request(self.url, body, {"content-type": "application/json"}), timeout=900) as response:
            return json.loads(response.read())

    @staticmethod
    def cast(*arguments):
        result = subprocess.run(["cast", *arguments], capture_output=True, text=True)
        if result.returncode:
            # What the node or cast said, not the command with its megabyte of calldata.
            raise RuntimeError((result.stderr.strip() or result.stdout.strip())[-500:] or "cast failed")
        return result.stdout.strip()

    def script(self, signature, *arguments, broadcast=False):
        command = ["forge", "script", SCRIPT, "--rpc-url", self.url, "--sig", signature, *arguments]
        if broadcast:
            command += ["--broadcast", "--private-key", self.key, "--slow"]
        output = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        if output.returncode:
            raise SystemExit(output.stdout[-3000:] + output.stderr[-3000:])
        return dict(re.findall(r"^\s*(\w+) (0x[0-9a-fA-F]*)$", output.stdout, re.MULTILINE))

    def send(self, to, calldata, gas=None):
        """Send a transaction and return what its receipt and its bytes say."""
        # Ask the node what the call needs, so a refusal comes back with its reason.
        limit = gas or int(self.estimate(to, calldata) * 1.25)
        started = time.time()
        receipt = json.loads(self.cast(
            "send", "--json", "--rpc-url", self.url, "--private-key", self.key, "--gas-limit", str(limit), to, calldata,
        ))
        seconds = time.time() - started
        if receipt["status"] != "0x1":
            raise RuntimeError(f"reverted: {receipt['transactionHash']}")
        return self.receipt(receipt, seconds)

    def receipt(self, receipt, seconds=None):
        data = bytes.fromhex(self.rpc("eth_getTransactionByHash", receipt["transactionHash"])["result"]["input"][2:])
        zeros = data.count(0)
        out = {
            "transactionHash": receipt["transactionHash"],
            "blockNumber": int(receipt["blockNumber"], 16),
            "gasUsed": int(receipt["gasUsed"], 16),
            "calldataBytes": len(data),
            "calldataZeroBytes": zeros,
        }
        if seconds is not None:
            out["seconds"] = round(seconds, 2)
        if "gasUsedForL1" in receipt:
            out["gasUsedForL1"] = int(receipt["gasUsedForL1"], 16)
        if brotli:
            # ArbOS prices a transaction's parent-chain data by its brotli-compressed size.
            out["calldataBrotliBytes"] = len(brotli.compress(data, quality=0))
        if self.target == "anvil":
            # Ethereum's two prices for the same bytes: the standard one, which adds to
            # execution, and EIP-7623's floor for the whole transaction.
            tokens = zeros + 4 * (len(data) - zeros)
            out["calldataGas"] = 4 * zeros + 16 * (len(data) - zeros)
            out["floorGas"] = 21_000 + 10 * tokens
        return out

    def estimate(self, to, calldata):
        answer = self.rpc("eth_estimateGas", {"from": self.sender, "to": to, "data": calldata})
        if "error" in answer:
            raise RuntimeError(json.dumps(answer["error"])[:400])
        return int(answer["result"], 16)

    def call(self, to, calldata):
        answer = self.rpc("eth_call", {"from": self.sender, "to": to, "data": calldata}, "latest")
        if "error" in answer:
            raise RuntimeError(json.dumps(answer["error"])[:400])
        return answer["result"]


def spread(values):
    return {"median": round(statistics.median(values), 3), "min": round(min(values), 3), "max": round(max(values), 3), "runs": len(values)}


def total(transactions):
    out = {key: sum(tx[key] for tx in transactions) for key in ("gasUsed", "calldataBytes") if transactions}
    for key in ("calldataBrotliBytes", "gasUsedForL1", "calldataGas"):
        if transactions and key in transactions[0]:
            out[key] = sum(tx[key] for tx in transactions)
    out["transactions"] = len(transactions)
    return out


class Bench:
    def __init__(self, chain, prover, exporter, stylus):
        self.chain, self.prover, self.exporter, self.stylus = chain, prover, exporter, stylus
        self.salt = int(time.time()) << 16  # groups of accounts never collide across runs
        self.seeds = ["0x" + hashlib.sha256(b"lean-sphincs-bench-%d" % i).hexdigest() for i in range(256)]
        with ThreadPoolExecutor(8) as pool:
            self.keys = list(pool.map(lambda seed: request(prover, "public-key", {"seed": seed})["publicKey"], self.seeds))
        logged = chain.script("deploy(address,address)", *stylus, broadcast=True)
        self.deployment = logged.pop("deployment")
        self.addresses = logged

    def array(self, items):
        return "[" + ",".join(items) + "]"

    def sign(self, digests, count, kind=0):
        """One signature per account, over the 32-byte digests in account order."""
        if kind == ECDSA:  # the script signs these itself
            return [{"signature": "0x"}] * count
        if kind == SIZE_ONLY:  # bytes as dense as hash values
            return [{"signature": "0x" + hashlib.shake_256(b"size-only-%d" % i).hexdigest(self.signature_bytes)}
                    for i in range(count)]
        def one(i):
            digest = "0x" + digests[2 + 64 * i:66 + 64 * i]
            return {"publicKey": self.keys[i], "digest": digest,
                    "signature": request(self.prover, "sign", {"seed": self.seeds[i], "digest": digest})["signature"]}
        with ThreadPoolExecutor(8) as pool:
            return list(pool.map(one, range(count)))

    def group(self, kind, count):
        """`count` fresh accounts of `kind`, and the salt that names them."""
        self.salt += 1 << 12
        for start in range(0, count, ACCOUNTS_PER_PROVISION):
            keys = self.keys[start:start + ACCOUNTS_PER_PROVISION]
            self.chain.script(
                "provision(bytes,uint256,bytes32[],uint256)", self.deployment, str(kind), self.array(keys),
                str(self.salt + start), broadcast=True,
            )
        return self.salt

    # ---- parts ----

    def verifier(self):
        digest = "0x" + hashlib.sha256(b"lean-sphincs-bench-probe").hexdigest()
        signature = request(self.prover, "sign", {"seed": self.seeds[0], "digest": digest})["signature"]
        out = {}
        for name, verifier in (("solidity", self.addresses["evmVerifier"]),
                               ("solidityUnrolled", self.addresses["unrolledVerifier"]), ("stylus", self.stylus[0])):
            if int(verifier, 16) == 0:
                continue
            probe = self.chain.cast(
                "call", "--rpc-url", self.chain.url, self.addresses["probe"],
                "verify(address,bytes32,bytes32,bytes)(uint256,bool)", verifier, self.keys[0], digest, signature,
            ).split()
            calldata = self.chain.cast("calldata", "verify(bytes32,bytes32,bytes)", self.keys[0], digest, signature)
            data = bytes.fromhex(calldata[2:])
            out[name] = {
                "executionGas": int(probe[0]),
                "accepted": probe[-1] == "true",
                "transactionEstimateGas": self.chain.estimate(verifier, calldata),
                "calldataBytes": len(data),
                "calldataGasEthereum": 4 * data.count(0) + 16 * (len(data) - data.count(0)),
            }
        return out

    def direct(self, kind, count, salt, calls=1):
        """Every account's next operation through `handleOps`, each with its own signature."""
        keys = self.keys[:count]
        digests = self.chain.script(
            "directDigests(bytes,uint256,bytes32[],uint256,uint256)", self.deployment, str(kind), self.array(keys),
            str(salt), str(calls),
        )["digests"]
        started = time.time()
        signatures = self.sign(digests, count, kind)
        signing = time.time() - started
        transactions, packed = [], None
        for start in range(0, count, DIRECT_PER_TX):
            part = signatures[start:start + DIRECT_PER_TX]
            logged = self.chain.script(
                "direct(bytes,uint256,bytes32[],uint256,uint256,bytes[])", self.deployment, str(kind),
                self.array(keys[start:start + DIRECT_PER_TX]), str(salt + start), str(calls),
                self.array(s["signature"] for s in part),
            )
            packed = int(logged["packedBytes"], 16)
            transactions.append(self.chain.send(self.addresses["entryPoint"], logged["handleOps"]))
        return {"operations": count, "calls": calls, "packedOperationBytes": packed,
                "signingSeconds": round(signing, 2), "total": total(transactions), "receipts": transactions}

    def validation(self, kind):
        """Gas of `validateUserOp` for a fresh account's first operation, and its answer."""
        salt, keys = self.group(kind, 1), self.array(self.keys[:1])
        arguments = (self.deployment, str(kind), keys, str(salt), "1")
        digests = self.chain.script("directDigests(bytes,uint256,bytes32[],uint256,uint256)", *arguments)["digests"]
        logged = self.chain.script(
            "direct(bytes,uint256,bytes32[],uint256,uint256,bytes[])", *arguments,
            self.array(s["signature"] for s in self.sign(digests, 1, kind)),
        )
        # The probe's code stands at the EntryPoint's address for this call only.
        entry = self.addresses["entryPoint"]
        code = self.chain.rpc("eth_getCode", self.addresses["probe"], "latest")["result"]
        answer = self.chain.rpc(
            "eth_call", {"from": self.chain.sender, "to": entry, "data": logged["validation"]}, "latest", {entry: {"code": code}},
        )
        if "error" in answer:
            raise RuntimeError(json.dumps(answer["error"])[:400])
        gas, validation_data = (int(answer["result"][2 + 64 * i:66 + 64 * i], 16) for i in range(2))
        if validation_data:
            raise RuntimeError(f"validateUserOp answered {validation_data:#x}")
        return {"validateUserOpGas": gas}

    def prove(self, signatures, rate=None, repeats=1):
        """A native proof of the signed claims, the envelope the backend takes, and timings."""
        payload = {"signatures": sorted(signatures, key=lambda s: (s["publicKey"], s["digest"]))}
        if rate:
            payload["logInvRate"] = rate
        proving, augmenting = [], []
        for _ in range(repeats):
            started = time.time()
            native = request(self.prover, "prove", payload)
            proving.append(time.time() - started)
            started = time.time()
            augmented = request(self.exporter, "augment", {"claims": native["claims"], "proof": native["proof"]})
            augmenting.append(time.time() - started)
        return native, augmented, {
            "logInvRate": native["metrics"]["logInvRate"],
            "nativeProofBytes": augmented["nativeBytes"],
            "envelopeBytes": augmented["proofBytes"],
            "guestOpeningBytes": augmented["proofBytes"] - augmented["nativeBytes"],
            "provingSeconds": spread(proving),
            "proverReportedProveMs": round(native["metrics"]["proveMs"], 1),
            "augmentingSeconds": spread(augmenting),
        }

    def stage(self, envelope):
        """Publish an envelope in contract code, as the backend's chunk transport reads it."""
        proof = bytes.fromhex(envelope[2:])
        started = time.time()
        receipts, addresses = [], []
        for at in range(0, len(proof), CHUNK_BYTES):
            code = b"\x00" + proof[at:at + CHUNK_BYTES]
            size = len(code).to_bytes(4, "big")
            init = b"\x63" + size + b"\x60\x12\x60\x00\x39\x63" + size + b"\x60\x00\xf3" + code
            receipt = json.loads(self.chain.cast(
                "send", "--json", "--rpc-url", self.chain.url, "--private-key", self.chain.key, "--create", "0x" + init.hex(),
            ))
            if receipt["status"] != "0x1":
                raise RuntimeError("a proof chunk was not deployed")
            receipts.append(self.chain.receipt(receipt))
            addresses.append(bytes.fromhex(receipt["contractAddress"][2:]))
        digest = bytes.fromhex(self.chain.cast("keccak", envelope)[2:])
        locator = b"LVC1" + len(proof).to_bytes(4, "little") + digest + b"".join(addresses)
        return "0x" + locator.hex(), {"seconds": round(time.time() - started, 2), "total": total(receipts), "receipts": receipts}

    def aggregated_inputs(self, count, salt, proof="0x"):
        return self.chain.script(
            "aggregated(bytes,bytes32[],uint256,bytes)", self.deployment, self.array(self.keys[:count]), str(salt), proof,
        )

    def aggregate(self, count, salt, repeats):
        """Every account's next operation through `handleAggregatedOps` under one staged proof."""
        inputs = self.aggregated_inputs(count, salt)
        started = time.time()
        signatures = self.sign(inputs["digests"], count)
        signing = time.time() - started
        native, augmented, proof = self.prove(signatures, repeats=repeats)
        if native["claims"] != inputs["claims"]:
            raise SystemExit("The proved claims are not the claims the accounts make")
        locator, staging = self.stage(augmented["proof"])
        calldata = self.aggregated_inputs(count, salt, locator)["aggregated"]
        out = {"operations": count, "signingSeconds": round(signing, 2), "proof": proof, "staging": staging}
        try:
            final = self.chain.send(self.addresses["entryPoint"], calldata)
        except RuntimeError as error:
            # Record why the target would not run it.
            out["failed"] = str(error)[-600:]
            return out
        out["handleAggregatedOps"] = final
        everything = staging["receipts"] + [final]
        out["total"] = total(everything)
        return out

    def sweep(self, count):
        """The prover's rate settings on one batch, verified on chain without consuming it."""
        salt = self.group(2, count)
        inputs = self.aggregated_inputs(count, salt)
        signatures = self.sign(inputs["digests"], count)
        rows = []
        for rate in (1, 2, 3, 4):
            _, augmented, proof = self.prove(signatures, rate=rate, repeats=3)
            locator, staging = self.stage(augmented["proof"])
            calldata = self.aggregated_inputs(count, salt, locator)["validateSignatures"]
            proof["stagingGas"] = staging["total"]["gasUsed"]
            proof["stagingTransactions"] = staging["total"]["transactions"]
            # `validateSignatures` as a transaction: the aggregator's sort and the Stylus verifier.
            proof["validateSignaturesEstimateGas"] = self.chain.estimate(self.addresses["aggregator"], calldata)
            rows.append(proof)
        return {"operations": count, "rates": rows}, salt, signatures

    def inline(self, count, salt, signatures):
        """`handleAggregatedOps` carrying the smallest envelope itself."""
        _, augmented, proof = self.prove(signatures, rate=4)
        calldata = self.aggregated_inputs(count, salt, augmented["proof"])["aggregated"]
        out = {"operations": count, "logInvRate": 4, "envelopeBytes": proof["envelopeBytes"],
               "transactionCalldataBytes": (len(calldata) - 2) // 2}
        try:
            out["handleAggregatedOps"] = self.chain.send(self.addresses["entryPoint"], calldata)
        except RuntimeError as error:
            out["rejected"] = str(error)[-600:]
        return out


def transaction_limit(chain):
    """The largest calldata the node takes in one transaction, by bisection on real sends."""
    def accepted(size):
        data = "0x" + hashlib.shake_256(b"lean-sphincs-limit").hexdigest(size)
        try:
            chain.send("0x000000000000000000000000000000000000dEaD", data, gas=8_000_000)
            return None
        except RuntimeError as error:
            return str(error)[-300:]
    low, high, refusal = 60_000, 200_000, None
    if accepted(low) is not None:
        return {"note": f"{low} bytes refused"}
    while high - low > 256:
        middle = (low + high) // 2
        answer = accepted(middle)
        if answer is None:
            low = middle
        else:
            high, refusal = middle, answer
    return {"largestAcceptedCalldataBytes": low, "smallestRefusedCalldataBytes": high, "refusal": refusal}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", choices=("anvil", "nitro"))
    parser.add_argument("--sizes", type=int, nargs="+", default=[1, 8, 16, 32, 64, 128, 256])
    parser.add_argument("--parts", nargs="+", default=["verifier", "validation", "direct", "aggregate", "batch", "projection", "sweep", "inline"])
    parser.add_argument("--signature-bytes", type=int, nargs="+", default=[7776, 5736],
                        help="signature field sizes of the projection: today's envelope, and a 5,700-byte signature in it")
    parser.add_argument("--kinds", nargs="+", default=["solidity", "solidityUnrolled", "stylus", "stylusWithAggregator", "ecdsa"],
                        help="which direct verifiers to measure")
    parser.add_argument("--merge", action="store_true", help="add the chosen parts to the existing results file")
    parser.add_argument("--repeats", type=int, default=5, help="proving and augmenting runs per batch")
    args = parser.parse_args()
    prover, exporter = build(ROOT)
    result_path = ROOT / f"test/formal/bench/{args.target}.json"
    result_path.parent.mkdir(exist_ok=True)

    anvil = None
    if args.target == "anvil":
        anvil = subprocess.Popen(
            ["anvil", "--hardfork", ANVIL_FORK, "--port", str(ANVIL_PORT), "--silent"], stdout=subprocess.DEVNULL)
        chain = Chain("anvil", f"http://127.0.0.1:{ANVIL_PORT}")
        for _ in range(50):
            try:
                chain.rpc("eth_chainId")
                break
            except OSError:
                time.sleep(0.2)
        stylus = ("0x" + "00" * 20, "0x" + "00" * 20)
        parts = [part for part in args.parts if part in ("verifier", "validation", "direct", "batch", "projection")]
        kinds = {"solidity": 0, "solidityUnrolled": 3, "ecdsa": ECDSA}
    else:
        chain = Chain("nitro", os.environ.get("NITRO_RPC_URL", "http://127.0.0.1:18549"))
        if chain.cast("chain-id", "--rpc-url", chain.url) != "412346":
            raise SystemExit("This target is a local Nitro development chain (412346)")
        stylus = (os.environ["NITRO_DIRECT_VERIFIER"], os.environ["NITRO_AGGREGATE_VERIFIER"])
        parts = args.parts
        kinds = {"solidity": 0, "solidityUnrolled": 3, "stylus": 1, "stylusWithAggregator": 2, "ecdsa": ECDSA}

    try:
        bench = Bench(chain, prover, exporter, stylus)
        results = {
            "target": args.target,
            "chainId": int(chain.cast("chain-id", "--rpc-url", chain.url)),
            "client": chain.rpc("web3_clientVersion")["result"],
            "hardFork": ANVIL_FORK if args.target == "anvil" else None,
            "prover": {"cpus": os.cpu_count(), "machine": " ".join(os.uname()[i] for i in (0, 4))},
            "directOperationsPerTransaction": DIRECT_PER_TX,
            "contracts": bench.addresses | {"stylusDirectVerifier": stylus[0], "stylusAggregateVerifier": stylus[1]},
        }

        if args.merge and result_path.exists():
            # Add this run's parts to an earlier run's file.
            results = json.loads(result_path.read_text())

        def save():
            result_path.write_text(json.dumps(results, indent=1) + "\n")

        if "limit" in parts:
            results["transactionLimit"] = transaction_limit(chain)
            save()
        if "verifier" in parts:
            results["verifier"] = bench.verifier()
            save()
        if "validation" in parts:
            results.setdefault("validation", {})
            for name, kind in kinds.items():
                if name != "stylusWithAggregator" and name in args.kinds:
                    results["validation"][name] = bench.validation(kind)
                    save()
        if "batch" in parts:
            results.setdefault("batch", {})
            for name, kind in kinds.items():
                if name == "stylusWithAggregator" or name not in args.kinds:
                    continue
                results["batch"][name] = {
                    "eightCallsOneOperation": bench.direct(kind, 1, bench.group(kind, 1), calls=8),
                    "oneCallOneOperation": bench.direct(kind, 1, bench.group(kind, 1), calls=1),
                }
                save()
        if "projection" in parts:
            results.setdefault("projection", {})
            for size in args.signature_bytes:
                bench.signature_bytes = size
                salt = bench.group(SIZE_ONLY, 1)
                results["projection"][str(size)] = {
                    "validation": bench.validation(SIZE_ONLY),
                    "fresh": bench.direct(SIZE_ONLY, 1, salt), "active": bench.direct(SIZE_ONLY, 1, salt),
                }
                save()
        if "direct" in parts or "aggregate" in parts:
            results.setdefault("batches", [])
            for count in args.sizes:
                row = next((r for r in results["batches"] if r["operations"] == count), {"operations": count})
                for name, kind in kinds.items():
                    # Solidity on Nitro and Stylus without an aggregator only need a few sizes:
                    # the per-operation cost does not depend on the batch.
                    if "direct" not in parts or name not in args.kinds:
                        continue
                    if name not in ("solidityUnrolled", "stylusWithAggregator") and count not in (1, 8, 64):
                        continue
                    salt = bench.group(kind, count)
                    row[f"direct:{name}"] = {"fresh": bench.direct(kind, count, salt), "active": bench.direct(kind, count, salt)}
                    results["batches"] = [r for r in results["batches"] if r["operations"] != count] + [row]
                    save()
                if "aggregate" in parts and args.target == "nitro":
                    salt = bench.group(2, count)
                    row["aggregate"] = {"fresh": bench.aggregate(count, salt, args.repeats)}
                    if "failed" not in row["aggregate"]["fresh"]:
                        row["aggregate"]["active"] = bench.aggregate(count, salt, 1)
                    results["batches"] = [r for r in results["batches"] if r["operations"] != count] + [row]
                    save()
                print(f"measured {count} operations", flush=True)
        if "sweep" in parts and args.target == "nitro":
            results["sweep"], results["inline"] = [], []
            for count in (1, 64):
                swept, salt, signatures = bench.sweep(count)
                results["sweep"].append(swept)
                save()
                if "inline" in parts:
                    results["inline"].append(bench.inline(count, salt, signatures))
                    save()
        print(f"wrote {result_path.relative_to(ROOT)}")
    finally:
        if anvil:
            anvil.terminate()


if __name__ == "__main__":
    main()
