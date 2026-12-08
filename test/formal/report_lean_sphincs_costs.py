"""Print the tables of test/formal/COSTS.md from the benchmark results in test/formal/bench/."""

import json
from pathlib import Path

BENCH = Path(__file__).parent / "bench"
NAMES = {
    "solidity": "Solidity (`LeanSphincsVerifierEVM`)",
    "solidityUnrolled": "Solidity, unrolled (`LeanSphincsVerifierUnrolled`)",
    "stylus": "Stylus direct verifier",
    "stylusWithAggregator": "Stylus direct verifier",
    "ecdsa": "ECDSA (`ECDSAValidator`), for comparison",
}


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "|".join("---" if i == 0 else "---:" for i in range(len(header))) + "|")
    for row in rows:
        print("| " + " | ".join(f"{cell:,}" if isinstance(cell, int) else str(cell) for cell in row) + " |")
    print()


def verifier(results, target):
    print(f"### One call to `verify`, {target}\n")
    table(
        ["Verifier", "Execution gas", "As a transaction (`eth_estimateGas`)", "Calldata bytes"],
        [[NAMES[name], v["executionGas"], v["transactionEstimateGas"], v["calldataBytes"]] for name, v in results["verifier"].items()],
    )


def validation(results, target):
    print(f"### The validation phase of one operation, {target}\n")
    rows = []
    for name, v in results.get("validation", {}).items():
        verify = results["verifier"].get(name, {}).get("executionGas")
        rows.append([NAMES[name], v["validateUserOpGas"]] + ([verify, v["validateUserOpGas"] - verify] if verify else ["", ""]))
    table(["Verifier", "`validateUserOp` gas", "Of which the call to `verify`", "Kernel and the validator"], rows)


def direct(results, target):
    print(f"### Direct operations through `handleOps`, {target}\n")
    rows = []
    for batch in sorted(results["batches"], key=lambda b: b["operations"]):
        n = batch["operations"]
        for key, runs in batch.items():
            if not key.startswith("direct:"):
                continue
            name = key.split(":")[1]
            if name == "stylus":
                continue  # the same verifier as stylusWithAggregator, shown once
            fresh, active = runs["fresh"]["total"], runs["active"]["total"]
            row = [n, NAMES[name], fresh["transactions"], fresh["gasUsed"] // n, active["gasUsed"] // n, fresh["calldataBytes"] // n]
            if "floorGas" in runs["active"]["receipts"][0]:
                floor = sum(r["floorGas"] for r in runs["active"]["receipts"]) // n
                row += [floor, max(0, active["gasUsed"] // n - floor)]
            else:
                row.append(fresh.get("calldataBrotliBytes", 0) // n)
            rows.append(row)
    header = ["Operations", "Verifier", "Transactions", "Gas per operation, fresh account", "Gas per operation, active account", "Calldata bytes per operation"]
    if results["target"] == "anvil":
        header += ["EIP-7623 floor per operation", "Active account's gas above the floor"]
    else:
        header.append("Brotli-compressed bytes per operation")
    table(header, rows)


def aggregate(results):
    print("### Aggregation against direct, Nitro, the same number of fresh accounts each\n")
    rows, detail = [], []
    for batch in sorted(results["batches"], key=lambda b: b["operations"]):
        n = batch["operations"]
        if "aggregate" not in batch:
            continue
        for state in ("fresh", "active"):
            run = batch["aggregate"].get(state)
            if run is None:
                continue
            stylus = batch["direct:stylusWithAggregator"][state]["total"]
            unrolled = batch.get("direct:solidityUnrolled", {}).get(state, {}).get("total")
            if "failed" in run:
                rows.append([n, state, stylus["gasUsed"], unrolled["gasUsed"] if unrolled else "", "did not run", "", "", "", ""])
                continue
            final, staging = run["handleAggregatedOps"]["gasUsed"], run["staging"]["total"]["gasUsed"]
            rows.append([
                n, state, stylus["gasUsed"], unrolled["gasUsed"] if unrolled else "", final, staging, final + staging,
                stylus["gasUsed"] - final, f"{(final + staging) / stylus['gasUsed']:.1f}x",
            ])
            if state == "fresh":
                proof = run["proof"]
                detail.append([
                    n, proof["nativeProofBytes"], proof["guestOpeningBytes"], proof["envelopeBytes"],
                    run["staging"]["total"]["transactions"], run["total"]["calldataBytes"], stylus["calldataBytes"],
                    f"{proof['provingSeconds']['median']} ({proof['provingSeconds']['min']}-{proof['provingSeconds']['max']})",
                    f"{proof['augmentingSeconds']['median']} ({proof['augmentingSeconds']['min']}-{proof['augmentingSeconds']['max']})",
                    run["staging"]["seconds"], run["handleAggregatedOps"]["seconds"],
                ])
    table(
        ["Operations", "Accounts", "Direct, Stylus: total gas", "Direct, unrolled Solidity: total gas", "`handleAggregatedOps` gas",
         "Staging gas", "Aggregate total gas", "Budget for delivering the proof", "Aggregate total / direct"],
        rows,
    )
    print("### The aggregate path in detail, fresh accounts\n")
    table(
        ["Operations", "Native proof bytes", "Guest-opening bytes", "Envelope bytes", "Staging transactions",
         "Bytes published, aggregate", "Bytes published, direct", "Proving s, median (range)", "Augmenting s, median (range)",
         "Staging s", "Final submission s"],
        detail,
    )


def sweep(results):
    print("### The prover's rate settings\n")
    rows = []
    for part in results.get("sweep", []):
        for rate in part["rates"]:
            rows.append([
                part["operations"], rate["logInvRate"], rate["nativeProofBytes"], rate["guestOpeningBytes"], rate["envelopeBytes"],
                rate["stagingTransactions"], rate["stagingGas"], rate["validateSignaturesEstimateGas"],
                f"{rate['provingSeconds']['median']} ({rate['provingSeconds']['min']}-{rate['provingSeconds']['max']})",
            ])
    table(
        ["Operations", "`logInvRate`", "Native proof bytes", "Guest-opening bytes", "Envelope bytes", "Staging transactions",
         "Staging gas", "`validateSignatures` gas, as a transaction", "Proving s, median (range)"],
        rows,
    )


def batch(results, target):
    print(f"### One signature for eight calls, {target}\n")
    rows = []
    for name, runs in results.get("batch", {}).items():
        eight, one = runs["eightCallsOneOperation"], runs["oneCallOneOperation"]
        rows.append([NAMES[name], one["total"]["gasUsed"], eight["total"]["gasUsed"], eight["total"]["gasUsed"] // 8,
                     one["packedOperationBytes"], eight["packedOperationBytes"]])
    table(
        ["Verifier", "One call, one operation: gas", "Eight calls, one operation: gas", "Gas per call", "Packed operation bytes, one call",
         "Packed operation bytes, eight calls"],
        rows,
    )


def projection(results, target):
    print(f"### One operation by signature size, no verification, {target}\n")
    rows = []
    for size, run in sorted(results.get("projection", {}).items(), key=lambda item: -int(item[0])):
        fresh, active = run["fresh"], run["active"]
        row = [int(size), run["validation"]["validateUserOpGas"], fresh["total"]["gasUsed"], active["total"]["gasUsed"],
               fresh["total"]["calldataBytes"], fresh["packedOperationBytes"]]
        rows.append(row + [active["receipts"][0].get("floorGas", "")])
    table(["Signature field bytes", "`validateUserOp` gas", "Operation gas, fresh account", "Operation gas, active account",
           "Transaction calldata bytes", "Packed operation bytes", "EIP-7623 floor"], rows)


def main():
    anvil = json.loads((BENCH / "anvil.json").read_text())
    nitro = json.loads((BENCH / "nitro.json").read_text())
    ethereum = f"Ethereum rules (Anvil {anvil['client'].split('/')[-1]}, {anvil['hardFork']})"
    arbitrum = f"Nitro ({nitro['client'].split('/')[1].split('+')[0]})"
    verifier(anvil, ethereum)
    verifier(nitro, arbitrum)
    validation(anvil, ethereum)
    validation(nitro, arbitrum)
    direct(anvil, ethereum)
    direct(nitro, arbitrum)
    aggregate(nitro)
    sweep(nitro)
    batch(anvil, ethereum)
    batch(nitro, arbitrum)
    projection(anvil, ethereum)
    projection(nitro, arbitrum)
    print("### Limits met\n")
    print(json.dumps({"nitroTransactionLimit": nitro.get("transactionLimit"), "inline": [
        {key: value for key, value in run.items() if key != "handleAggregatedOps"} for run in nitro.get("inline", [])
    ]}, indent=1))


if __name__ == "__main__":
    main()
