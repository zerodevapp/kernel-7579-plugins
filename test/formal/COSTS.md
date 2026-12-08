# What leanSPHINCS authorization costs, and what to deploy

Measurements of Kernel ERC-4337 user operations authorized by leanSPHINCS, with the 7,740-byte signing profile unchanged, on Ethereum's rules and on Arbitrum Nitro. Every figure below is from one of the result files in `bench/`, which hold every receipt.

Three words are used strictly. **Measured**: read from a receipt, an `eth_call`, or a file's size. **Extrapolated**: computed from measurements, and marked. **Unverified**: taken from a source and not checked here, and marked.

## Decision

| Target | Recommended path | Canonical ERC-7562 mempool | Private bundler | Measured cost per operation | Break-even for aggregation |
|---|---|---|---|---|---|
| Ethereum L1 | Direct, `LeanSphincsVerifierUnrolled` | Refused: 8,416 packed bytes against 8,192 | Admitted and executed by Alto | 321,800 gas in a bundle of 8 or more, 341,440 alone. This is the EIP-7623 calldata floor, so no verifier change lowers it | No aggregate verifier exists for the EVM |
| Vanilla EVM L2 | Direct, `LeanSphincsVerifierUnrolled` | Refused, same size | Admitted where the bundler allows the size | 271,600 gas on an active account, 305,700 on a fresh one, where the chain applies no calldata floor (measured on Nitro, running the same EVM code). The L1 figures where it applies EIP-7623. Plus the chain's data fee for about 8.5 kB | No aggregate verifier exists for the EVM |
| Arbitrum Stylus | Direct, `LeanSphincsVerifierUnrolled`. The Stylus direct verifier costs 8,500 gas more per operation | Refused, same size | Admitted where the bundler allows the size | 271,600 gas active, 305,700 fresh, plus the data fee for about 7.9 kB after compression | None observed. At 64 operations the aggregate path costs 5.1 times direct. Above about 114 operations the batch no longer fits one transaction |

Direct verification wins at every batch size that could be run. Aggregation loses because the proof has to be stored in contract code before the verifier can read it, and that costs four times what the whole direct batch costs. If the proof could be delivered for nothing, aggregation would save 10 to 17 percent of gas at 64 operations.

For a wallet, the saving available today is batching calls: eight calls under one signature cost 368,354 gas on Nitro, 46,044 per call, against 271,600 per call as separate operations.

## 1. Direct verification

### It works end to end

`test/integration/LeanSphincsKernelDirect.t.sol` deploys the real EntryPoint, the real Kernel and a verifier, configures the modules with `aggregator = address(0)`, and sends operations carrying real signatures through `EntryPoint.handleOps`. It covers a root validator, a root permission made of a policy and `LeanSphincsSigner`, and one batch of eight calls. It runs for `LeanSphincsVerifierEVM`, for `LeanSphincsVerifierUnrolled`, and for the Verity builds of the modules. A changed signature, a signature of another operation, a signature under another key, a policy denial with a valid signature, and a consumed nonce are each rejected.

### What a bundler does with it

| | Result | How it was established |
|---|---|---|
| Canonical mempool (ERC-7562) | **Refused.** LIM-010 limits a packed, ABI-encoded operation to 8,192 bytes. A root-validator call is 8,416, a permission call 8,640, an eight-call batch 10,176. With empty calldata the operation is exactly 8,192, so no operation that does anything fits | Measured on the encoded operations. No canonical-mempool bundler was run |
| Canonical verification gas (LIM-060, below 500,000) | Fits. Alto estimates a verification gas limit of 192,605 with `LeanSphincsVerifierEVM` and 144,998 with the unrolled verifier | Measured by the bundler's `eth_estimateUserOperationGas` |
| Private bundler | **Admitted and executed.** Alto at `2fef849b`, `--safe-mode false`, defaults otherwise, took the operation through `eth_sendUserOperation` and included it. The bundle transaction used 413,804 gas with `LeanSphincsVerifierEVM` and 342,075 with the unrolled verifier | Measured, `bench/bundler.json` |
| Alto's own limits | A bundle's `handleOps` calldata may be 90,000 bytes by default and its gas 16,000,000. Ten direct operations are 84,800 bytes | Read in Alto's source at that revision |

The operations here ask for 450,000 verification gas, 90,000 call gas and 180,000 pre-verification gas. Alto's estimate for the same operation is 192,605 (or 144,998), 30,971 and 183,882. Limits change what an account is charged for unused gas and do not change receipt gas.

### The verifier

`profile_lean_sphincs_verifier.py` adds up the gas of every instruction of one `verify` on a valid signature.

| Verifier | Execution gas | Instructions | Hashing | Stack moves | Jumps |
|---|---:|---:|---:|---:|---:|
| `LeanSphincsVerifierEVM` before this work | 154,119 | 41,327 | 22,896 | 79,525 | 25,200 |
| `LeanSphincsVerifierEVM` now | 147,499 | 39,741 | 22,896 | 75,423 | 18,692 |
| `LeanSphincsVerifierUnrolled` | 75,785 | 17,224 | 22,896 | 29,744 | 6,434 |

The 491 Keccak calls cost 22,896 gas in each. The rest is the compiler moving values around loops.

Two changes came out of the profile.

- **`LeanSphincsVerifierEVM`: a node's two children are placed by arithmetic, not a branch.** 6,620 gas less. Its Yul and bytecode equivalence checks were rerun and pass; the bytecode check's cut points were re-derived for the new build, whose runtime Keccak-256 is `0x8da3663afc6a5885a3426a230409af7acb4a8ed412efac96dfaf726fa92e7d89`.
- **`LeanSphincsVerifierUnrolled`: the same computation with its inner loops written out.** Generated by `generate_lean_sphincs_unrolled.py`. 71,714 gas less than the first. The technique is from RivaLabs' `SphincsVerifier_v5`, which verifies a different hash layout at the same signature size. `lean_sphincs_unrolled_yul.py` proves its Yul equal to the same reference as the other verifier's, and `lean_sphincs_unrolled_bytecode.py` proves the same of its compiled runtime, Keccak-256 `0x14d3283a6b67466b1c376dd0a0ed1dc941f3951f05d994faf84a2a158bd34a2c`, for every call the ABI accepts.

Both Solidity verifiers now have a proof at the Yul level and at the bytecode level against one reference, so the 72,000 gas no longer trade against assurance.

### The validation phase

The fair comparison of the three verifiers is what an account's validation costs with each, since that is the only part of an operation the verifier changes. The benchmark's `validation` part calls `account.validateUserOp` as the EntryPoint does (the probe's code stands at the EntryPoint's address for one `eth_call`) for a fresh Kernel account's first operation, root validator, one call.

| Verifier | `validateUserOp` gas | Of which the call to `verify` | Kernel and the validator |
|---|---:|---:|---:|
| `LeanSphincsVerifierEVM` | 188,884 | 152,052 | 36,832 |
| Stylus direct verifier (Nitro only) | 137,176 | 100,347 | 36,829 |
| `LeanSphincsVerifierUnrolled` | 117,158 | 80,338 | 36,820 |
| `ECDSAValidator`, for comparison | 28,370 | | |

The two Solidity rows are the same on Ethereum's rules and on Nitro. Kernel and the validator cost the same 36,800 whichever verifier they call, so the whole difference is the verifier: the unrolled one makes validation 38 percent cheaper than `LeanSphincsVerifierEVM` and 15 percent cheaper than Stylus.

### Against ECDSA

The same Kernel account, EntryPoint and call with `ECDSAValidator` as the root validator, measured by the same runs. Every figure is for one operation sent alone in its own `handleOps` transaction.

| | `ECDSAValidator` | `LeanSphincsVerifierEVM` | Stylus direct verifier | `LeanSphincsVerifierUnrolled` | Unrolled / ECDSA |
|---|---:|---:|---:|---:|---:|
| `validateUserOp` gas | 28,370 | 188,884 | 137,176 | 117,158 | 4.1 |
| Operation gas, Nitro, active account | 98,384 | 381,693 | 329,992 | 310,117 | 3.2 |
| Operation gas, Nitro, fresh account | 132,560 | 415,941 | 364,340 | 344,193 | 2.6 |
| Operation gas, Ethereum rules, active account | 98,384 | 381,825 | | 341,440 | 3.5 |
| Operation gas, Ethereum rules, fresh account | 132,572 | 415,989 | | 344,261 | 2.6 |
| Operation with eight calls, gas, Nitro, fresh account | 156,406 | 439,995 | 388,473 | 368,354 | 2.4 |
| Transaction calldata bytes | 868 | 8,548 | 8,548 | 8,548 | 9.8 |
| Packed operation bytes | 736 | 8,416 | 8,416 | 8,416 | 11.4 |

Validation is 89,000 gas dearer than ECDSA and the operation 212,000, so 123,000 of the gap, more than half, is not verification at all: it is carrying 7,680 more bytes through the transaction, the EntryPoint and Kernel. Under Ethereum's rules the calldata floor makes the gap 243,000. A faster verifier cannot close that part; a shorter signature can.

Sent alone, a Stylus operation costs 19,900 more than an unrolled one, as the validation figures predict. In a bundle of 8 the gap is 8,500 per operation: later calls to the Stylus program in one transaction cost less than the first (seen in the bundle receipts; the cause was not checked in Nitro's source).

### The calldata floor decides Ethereum

Under EIP-7623 a transaction pays at least 10 gas per calldata token, about 40 per nonzero byte. A direct operation's 8.5 kB of mostly nonzero bytes put that floor at 321,800 gas per operation in a bundle and 341,440 alone.

- With `LeanSphincsVerifierEVM` an active account's operation costs 343,300 in a bundle, 21,500 above the floor.
- With the unrolled verifier the execution would cost less than the floor, so the transaction pays the floor: 321,800 per operation, fresh or active.
- A bare `verify` transaction costs 333,010 with either verifier.

On Ethereum the unrolled verifier therefore saves 21,500 gas per operation on an active account and 55,800 on a fresh one, not 72,000, and nothing further can be saved without a shorter signature. On Nitro, which applies no such floor at this version, it saves the full 71,800.

## 2. Aggregation against direct

### How it was compared

For each batch size, two sets of fresh Kernel accounts are created with the same keys, the same validator (the Stylus direct verifier with the aggregator configured), the same first call and no prior state. One set sends its operations directly, in as many `handleOps` transactions as fit at ten operations each. The other sends them through `handleAggregatedOps` under one proof staged in contract code. Each set then sends a second operation the same way: the "active" rows. Nitro has no snapshots, so the two sets are different accounts in the same state, not the same accounts.

### Result

At 64 operations, measured:

| | Fresh accounts | Active accounts |
|---|---:|---:|
| Direct, Stylus verifier, 7 transactions | 20,052,983 | 17,865,602 |
| Direct, unrolled Solidity verifier, 7 transactions | 19,523,396 | 17,336,545 |
| `handleAggregatedOps`, 1 transaction | 17,479,696 | 14,746,116 |
| Staging the proof, 16 transactions | 84,626,532 | 83,933,280 |
| Aggregate path in total | 102,106,228 | 98,679,396 |
| Budget left for delivering the proof, against Stylus direct | 2,573,287 | 3,119,486 |
| Budget left, against unrolled Solidity direct | 2,043,700 | 2,590,429 |

The budget is what delivery of the proof may cost before aggregation stops being cheaper. It is negative at 1, 8, 16 and 32 operations: there `handleAggregatedOps` alone costs more than the whole direct batch. Staging costs 218 gas per proof byte, 30 times the budget.

### Reconciling the earlier figures

The earlier run reported, at 64 operations, a native proof of 280,200 bytes, 387,936 after augmentation, 84.56M staging gas and 16.39M for `handleAggregatedOps`, and a direct estimate that left about 1.54M for delivery. This run measures 279,912, 388,256, 84.63M and 17.48M on fresh accounts (14.75M on active ones). The proof differs by a few hundred bytes between runs because it depends on the claims.

The 1.54M came from an unlike comparison: the direct figure was measured on eight accounts that had already sent an operation, and the aggregate on accounts in a mixed state. Compared like with like the budget is 2.57M on fresh accounts and 3.12M on active ones. The conclusion does not change.

### Limits met

- **128 operations: refused as `oversized data`.** The `handleAggregatedOps` calldata for 128 compact operations is about 95 kB. The node took 84,882 bytes of calldata in one transaction and refused 85,019. At 745 bytes per compact operation, about 114 operations fit (extrapolated).
- **256 operations: `gas required exceeds allowance (50000000)`.** The chain's per-transaction limit is 32,000,000.
- **Direct ran at every size**, 128 and 256 included, in 13 and 26 transactions.

### Where the time goes

Median of five runs for proving and augmenting, one run for staging and submission, on 14 cores.

| Operations | Signing all, s | Proving, s | Augmenting, s | Staging, s | Final submission, s |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.1 | 0.62 | 0.93 | 3.3 | 0.15 |
| 64 | 0.8 | 0.91 | 0.92 | 4.0 | 0.20 |

Ranges are in the tables below. Staging and submission times are against a local node and say little about a real chain.

## 3. Ways to reduce the cost

### The prover's rate settings

The pinned prover takes `logInvRate` 1 to 4. The verifier fixes the query count for each rate in a table, so every setting meets the verifier's own security target; that the four are equally secure is leanVM's claim and was not checked here.

At 64 operations, measured: the envelope goes from 387,352 bytes at rate 1 to 261,536 at rate 4, staging from 84.4M to 57.0M gas, and `validateSignatures` from 11.98M to 6.55M. Proving takes about half a second longer.

With rate 4 the aggregate path at 64 operations would cost about 12.1M for `handleAggregatedOps` plus 57.0M staging, about 69M against 19.5M direct (extrapolated: the batch was not sent end to end at rate 4). The delivery budget rises to about 7.5M. Staging is still 7.6 times that.

### What the envelope is made of

| Part | Bytes at 64 operations, rate 1 | Varies with |
|---|---:|---|
| Native leanVM proof | 280,448 | The batch and the rate |
| Guest-opening proof and its points | 106,904 | Neither: about 107 kB at every size and rate |

Nothing in the envelope repeats between proofs. The opening proof authenticates the guest program's evaluation at a point the execution proof chooses, so it cannot be published once and reused. The verifier authenticates all of it: the execution proof by its transcript, the openings against the guest's commitment. That binding is why the 107 kB cannot simply be dropped.

### Passing the proof in the transaction

The Stylus verifier takes an inline proof. The transaction does not fit: with the smallest envelope, rate 4, `handleAggregatedOps` is 227,364 bytes for one operation and 308,932 for 64, and the node refuses both as `oversized data` (measured). Its limit is about 85,000 bytes of calldata. The smallest envelope is 2.7 times that.

### Other transports

Every transaction and every persistent write counted.

| Transport | Cost of delivering a 260 kB envelope | Status |
|---|---|---|
| Contract code, as now | 57M gas at rate 4, in 11 transactions: 218 gas per byte, almost all code deposit | Measured |
| Contract storage | About 690 gas per byte, 22,100 per 32-byte slot: three times contract code | Extrapolated from the storage price; not built |
| Inline calldata | No delivery gas. Needs a transaction limit above 310 kB | Measured as refused on this node |
| Verification split across transactions | Four transactions of calldata, each verifying part of the proof and leaving a small running state in storage. Perhaps 0.3M gas above the verification itself. At rate 4 it would put aggregation ahead from roughly 30 operations | Extrapolated; not built. It is a redesign of the backend: the verifier would resume from stored state, and its soundness argument would have to cover a proof split by its submitter |
| A chain with a larger transaction limit | Inline works, and aggregation costs about 12M at 64 operations against 19.5M direct | Extrapolated |

None of these is built here. The split verifier is the only one that could make aggregation pay on an unmodified Arbitrum chain, and it changes what the backend's soundness rests on.

### One signature for several calls

One account, eight calls of `counter.add(1)` in one Kernel batch, one signature (measured):

| Target and verifier | One call, one operation | Eight calls, one operation | Per call |
|---|---:|---:|---:|
| Ethereum rules, unrolled | 344,227 | 368,514 | 46,064 |
| Nitro, unrolled | 344,136 | 368,354 | 46,044 |
| Nitro, Stylus | 364,047 | 388,473 | 48,559 |

Eight separate operations from eight active accounts cost 2.17M on Nitro with the unrolled verifier. This needs nothing new: Kernel batches today.

### A signing profile that fits the public mempool

The 7,740-byte profile cannot enter the canonical mempool. The envelope is 7,776 bytes and the operation's fixed parts 416, which is the whole 8,192 before any calldata.

| Operation | Calldata, padded | Largest signature that fits | Bytes to remove |
|---|---:|---:|---:|
| A selector alone | 32 | 7,708 | 32 |
| One Kernel call | 224 | 7,516 | 224 |
| One Kernel call under a permission with one policy | 224, and 224 of wrapper | 7,292 | 448 |
| Eight Kernel calls | 1,984 | 5,756 | 1,984 |

A signature is 16 bytes of randomizer, 24 FORS openings of 176 bytes, and three hypertree layers of 1,156, 1,156 and 1,188 bytes. Two ways to shorten it, neither done here:

- **Fewer or shallower FORS trees, same hypertree.** The public key is the hypertree's root and does not depend on the FORS parameters, so existing keys would verify under such a profile. Removing two trees saves 352 bytes, enough for one Kernel call. It lowers how many signatures a key can make at a given security level.
- **A shorter hypertree as well.** RivaLabs' `SphincsVerifier_v6` uses heights 10, 7, 7 with 19 FORS trees of height 9: 6,524 bytes, and by their README about 2^24 signatures per key and about 70,000 gas (unverified). That fits a Kernel call and a permission call, not an eight-call batch. The public key changes, so accounts would install a new key.

Either is a separate decision with its own consequences:

- **Security.** leanVM's Lean proof of unforgeability is for the pinned parameters. A new profile needs its own analysis of how many signatures a key may make.
- **Verifier.** A new verifier and a new set of equivalence checks. The generator takes the parameters as constants, so the verifier is mechanical; the checks are not free.
- **Aggregation.** The pinned leanVM guest verifies only the pinned profile. A second profile is direct-only.
- **Compatibility.** The envelope's first three bytes name the profile. A second profile would take a new value, and the existing one, its keys and its signatures would keep working.

### The announced 144-bit profile

On the 7 December 2026 All Core Devs call the leanSPHINCS authors announced a new profile: a signature of "about 5.7 kilobytes" at 144 bits of security, and "about 400,000 gas" to verify in Solidity. Its parameters are not published: leanVM `main` still holds the 7,740-byte profile pinned here. So no verifier for it exists in this repository, and what follows measures only what the size decides.

An operation was sent through a root validator that accepts any signature unread (`SizeOnlyValidator` in the benchmark script), with a signature field of incompressible bytes: 7,776 bytes, today's envelope, and 5,736, a 5,700-byte signature in the same 36-byte envelope.

| One operation, no verification | 7,776 bytes (today) | 5,736 bytes | Saved |
|---|---:|---:|---:|
| Gas on Nitro, active account | 224,169 | 189,221 | 34,948 |
| Gas on Nitro, fresh account | 258,357 | 223,409 | 34,948 |
| EIP-7623 floor under Ethereum's rules | 341,590 | 260,500 | 81,090 |
| `validateUserOp` gas | 31,192 | 28,674 | 2,518 |
| Transaction calldata bytes | 8,548 | 6,532 | 2,016 |
| Packed operation bytes (canonical limit 8,192) | 8,416 | 6,400 | 2,016 |

The method checks out against the real verifier: `LeanSphincsValidator` uses 5,628 gas more than the stub validator, and with the 80,338 of `LeanSphincsVerifierUnrolled` the 7,776-byte row predicts 310,135 for an active account. The measured figure is 310,117.

What follows from the size alone:

- **The canonical mempool limit is met.** 6,400 packed bytes leave 1,792. By the table above, a 5,700-byte signature fits one Kernel call, a permission call, and an eight-call batch with 56 bytes to spare. A public key longer than 32 bytes takes from that margin.
- **An operation costs 194,849 gas plus the call to `verify`** on Nitro for an active account (189,221 and the validator's 5,628), and the larger of that and the 260,500 floor under Ethereum's rules.

| Gas of one call to `verify` | Operation on Nitro, active account | Operation under Ethereum's rules | Against today's unrolled verifier (310,117 and 341,440) |
|---:|---:|---:|---|
| 65,651 or less | 260,500 or less | 260,500 (the floor) | cheaper on both |
| 80,338 (today's unrolled verifier) | 275,187 | 275,187 | cheaper on both |
| 115,268 | 310,117 | 310,117 | equal on Nitro |
| 146,591 | 341,440 | 341,440 | equal under Ethereum's rules |
| 400,000 (the announced figure) | 594,849 | 594,849 | 1.9 and 1.7 times as much |

So the smaller signature pays for itself only if its verifier stays under about 115,000 gas on a chain without a calldata floor, and 147,000 with one. At the announced 400,000 an operation would cost more than today's, while fitting the public mempool. Whether that figure is a first implementation or what the parameters require is not known here; this repository's verifier for the current profile went from 147,499 to 75,785 gas by unrolling. Nitro's parent-chain data price is zero on the local chain, so the 2,016 bytes save more on a real rollup than these figures show.

When the specification is published, the work is: the reference model, both Solidity verifiers and their checks, the Verity verifier, the Stylus verifiers, the fixtures, a new profile value in the envelope, and wider key storage if the public key exceeds 32 bytes.

## 4. Reproduce

Pinned: Kernel `c960b42d`, EntryPoint 0.9 at `0x43370900c8de573dB349BEd8DD53b4Ebd3Cce709`, leanVM `de5d74a5`, project-sphincs `f72f7d6e` (copied to `stylus/`), Alto `2fef849b`. Foundry and Anvil 1.9.0, solc 0.8.30, Python 3 with `brotli`.

| Target | Parameters |
|---|---|
| Ethereum rules | Anvil 1.9.0, `--hardfork osaka`, chain 31337. A local chain at a pinned fork, not a fork of mainnet state |
| Nitro | `offchainlabs/nitro-node@sha256:87548501…` (v3.12.2), development chain 412346, ArbOS 116, parent-chain data price set to zero, per-transaction gas limit 32,000,000. Stylus verifiers built by `stylus/scripts/build-wasm.sh`, hashes in `stylus/wasm.sha256` |

```sh
# Direct verification through Kernel and the EntryPoint, and the size and gas limits
forge test --match-path test/integration/LeanSphincsKernelDirect.t.sol -vv

# Where the verifier's gas goes
python3 test/formal/profile_lean_sphincs_verifier.py out/LeanSphincsVerifierEVM.sol/LeanSphincsVerifierEVM.json \
    out/LeanSphincsVerifierUnrolled.sol/LeanSphincsVerifierUnrolled.json

# Ethereum rules
python3 test/formal/bench_lean_sphincs.py anvil --sizes 1 8 16 32 64

# Nitro: stylus/README.md starts the chain and deploys the verifiers
export NITRO_RPC_URL=http://127.0.0.1:18549 NITRO_DIRECT_VERIFIER=0x… NITRO_AGGREGATE_VERIFIER=0x…
python3 test/formal/bench_lean_sphincs.py nitro
python3 test/formal/bench_lean_sphincs.py nitro --merge --parts limit

# A real bundler
python3 test/formal/bundler_admission_lean_sphincs.py /path/to/alto --verifier solidity
python3 test/formal/bundler_admission_lean_sphincs.py /path/to/alto --verifier solidityUnrolled

# The tables below
python3 test/formal/report_lean_sphincs_costs.py
```

`bench/nitro.json` was assembled from several runs with `--merge`: the first measured everything, later ones added the unrolled verifier, the transaction limit, the 128-operation attempt and the rate sweep. Each run deploys its own contracts.

### What was not measured

- **Parent-chain data fees on Arbitrum.** The development chain prices parent-chain data at zero, so receipts show none. The tables give each transaction's bytes and their size under brotli, which is what ArbOS charges for; a direct operation compresses from 8,460 to about 7,900 bytes. The fee is those bytes at the chain's current price.
- **A fork of Ethereum mainnet.** The Ethereum figures are from a local chain under the same rules.
- **A canonical-mempool bundler.** The size rule was applied by measurement.
- **Rate 4 end to end.** The sweep staged each proof and estimated `validateSignatures`; it did not send the batch.
- **One run per figure**, except proving and augmenting times.

## Tables

#### One call to `verify`, Ethereum rules (Anvil v1.9.0, osaka)

| Verifier | Execution gas | As a transaction (`eth_estimateGas`) | Calldata bytes |
|---|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 152,052 | 333,010 | 7,876 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 80,338 | 333,010 | 7,876 |

#### One call to `verify`, Nitro (v3.12.2)

| Verifier | Execution gas | As a transaction (`eth_estimateGas`) | Calldata bytes |
|---|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 152,052 | 296,798 | 7,876 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 80,338 | 224,515 | 7,876 |
| Stylus direct verifier | 100,347 | 244,683 | 7,876 |

#### The validation phase of one operation, Ethereum rules (Anvil v1.9.0, osaka)

| Verifier | `validateUserOp` gas | Of which the call to `verify` | Kernel and the validator |
|---|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 188,884 | 152,052 | 36,832 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 117,158 | 80,338 | 36,820 |
| ECDSA (`ECDSAValidator`), for comparison | 28,370 |  |  |

#### The validation phase of one operation, Nitro (v3.12.2)

| Verifier | `validateUserOp` gas | Of which the call to `verify` | Kernel and the validator |
|---|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 188,884 | 152,052 | 36,832 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 117,158 | 80,338 | 36,820 |
| Stylus direct verifier | 137,176 | 100,347 | 36,829 |
| ECDSA (`ECDSAValidator`), for comparison | 28,370 |  |  |

#### Direct operations through `handleOps`, Ethereum rules (Anvil v1.9.0, osaka)

| Operations | Verifier | Transactions | Gas per operation, fresh account | Gas per operation, active account | Calldata bytes per operation | EIP-7623 floor per operation | Active account's gas above the floor |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | Solidity (`LeanSphincsVerifierEVM`) | 1 | 415,989 | 381,825 | 8,548 | 341,470 | 40,355 |
| 1 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 1 | 344,261 | 341,440 | 8,548 | 341,440 | 0 |
| 1 | ECDSA (`ECDSAValidator`), for comparison | 1 | 132,572 | 98,384 | 868 | 34,210 | 64,174 |
| 8 | Solidity (`LeanSphincsVerifierEVM`) | 1 | 377,519 | 343,325 | 8,460 | 321,848 | 21,477 |
| 8 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 1 | 321,698 | 321,792 | 8,460 | 321,792 | 0 |
| 8 | ECDSA (`ECDSAValidator`), for comparison | 1 | 97,099 | 62,911 | 780 | 14,776 | 48,135 |
| 16 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 2 | 321,816 | 321,831 | 8,460 | 321,831 | 0 |
| 32 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 4 | 321,785 | 321,801 | 8,460 | 321,801 | 0 |
| 64 | Solidity (`LeanSphincsVerifierEVM`) | 7 | 376,810 | 342,629 | 8,458 | 321,475 | 21,154 |
| 64 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 7 | 321,410 | 321,439 | 8,458 | 321,439 | 0 |
| 64 | ECDSA (`ECDSAValidator`), for comparison | 7 | 96,463 | 62,274 | 778 | 14,419 | 47,855 |

#### Direct operations through `handleOps`, Nitro (v3.12.2)

| Operations | Verifier | Transactions | Gas per operation, fresh account | Gas per operation, active account | Calldata bytes per operation | Brotli-compressed bytes per operation |
|---|---:|---:|---:|---:|---:|---:|
| 1 | Solidity (`LeanSphincsVerifierEVM`) | 1 | 415,941 | 381,693 | 8,548 | 8,115 |
| 1 | Stylus direct verifier | 1 | 364,340 | 329,992 | 8,548 | 8,056 |
| 1 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 1 | 344,193 | 310,117 | 8,548 | 8,107 |
| 1 | ECDSA (`ECDSAValidator`), for comparison | 1 | 132,560 | 98,384 | 868 | 367 |
| 8 | Solidity (`LeanSphincsVerifierEVM`) | 1 | 377,519 | 343,313 | 8,460 | 7,933 |
| 8 | Stylus direct verifier | 1 | 314,253 | 280,052 | 8,460 | 7,930 |
| 8 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 1 | 305,766 | 271,554 | 8,460 | 7,949 |
| 8 | ECDSA (`ECDSAValidator`), for comparison | 1 | 97,096 | 62,905 | 780 | 147 |
| 16 | Stylus direct verifier | 2 | 314,237 | 280,065 | 8,460 | 7,940 |
| 16 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 2 | 305,728 | 271,549 | 8,460 | 7,954 |
| 32 | Stylus direct verifier | 4 | 314,213 | 280,019 | 8,460 | 7,903 |
| 32 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 4 | 305,712 | 271,553 | 8,460 | 7,898 |
| 64 | Solidity (`LeanSphincsVerifierEVM`) | 7 | 376,820 | 342,624 | 8,458 | 7,915 |
| 64 | Stylus direct verifier | 7 | 313,327 | 279,150 | 8,458 | 7,904 |
| 64 | Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 7 | 305,053 | 270,883 | 8,458 | 7,913 |
| 64 | ECDSA (`ECDSAValidator`), for comparison | 7 | 96,463 | 62,275 | 778 | 142 |
| 128 | Stylus direct verifier | 13 | 312,877 | 278,701 | 8,458 | 7,899 |
| 256 | Stylus direct verifier | 26 | 312,891 | 278,694 | 8,458 | 7,904 |

#### Aggregation against direct, Nitro, the same number of fresh accounts each

| Operations | Accounts | Direct, Stylus: total gas | Direct, unrolled Solidity: total gas | `handleAggregatedOps` gas | Staging gas | Aggregate total gas | Budget for delivering the proof | Aggregate total / direct |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | fresh | 364,340 | 344,193 | 6,768,624 | 67,598,966 | 74,367,590 | -6,404,284 | 204.1x |
| 1 | active | 329,992 | 310,117 | 6,739,958 | 67,815,440 | 74,555,398 | -6,409,966 | 225.9x |
| 8 | fresh | 2,514,029 | 2,446,131 | 8,606,148 | 72,048,985 | 80,655,133 | -6,092,119 | 32.1x |
| 8 | active | 2,240,419 | 2,172,435 | 8,330,395 | 71,921,341 | 80,251,736 | -6,089,976 | 35.8x |
| 16 | fresh | 5,027,795 | 4,891,662 | 10,071,914 | 72,167,590 | 82,239,504 | -5,044,119 | 16.4x |
| 16 | active | 4,481,042 | 4,344,794 | 9,528,846 | 72,300,102 | 81,828,948 | -5,047,804 | 18.3x |
| 32 | fresh | 10,054,825 | 9,782,792 | 12,117,024 | 80,244,548 | 92,361,572 | -2,062,199 | 9.2x |
| 32 | active | 8,960,636 | 8,689,703 | 11,020,372 | 80,060,293 | 91,080,665 | -2,059,736 | 10.2x |
| 64 | fresh | 20,052,983 | 19,523,396 | 17,479,696 | 84,626,532 | 102,106,228 | 2,573,287 | 5.1x |
| 64 | active | 17,865,602 | 17,336,545 | 14,746,116 | 83,933,280 | 98,679,396 | 3,119,486 | 5.5x |
| 128 | fresh | 40,048,343 |  | did not run |  |  |  |  |
| 256 | fresh | 80,100,245 |  | did not run |  |  |  |  |

#### The aggregate path in detail, fresh accounts

| Operations | Native proof bytes | Guest-opening bytes | Envelope bytes | Staging transactions | Bytes published, aggregate | Bytes published, direct | Proving s, median (range) | Augmenting s, median (range) | Staging s | Final submission s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 203,096 | 107,640 | 310,736 | 13 | 312,331 | 8,548 | 0.616 (0.606-0.624) | 0.934 (0.925-1.321) | 3.28 | 0.15 |
| 8 | 223,460 | 107,288 | 330,748 | 14 | 337,514 | 67,684 | 0.648 (0.633-0.661) | 0.932 (0.928-0.937) | 3.51 | 0.16 |
| 16 | 223,480 | 107,640 | 331,120 | 14 | 343,774 | 135,368 | 0.732 (0.715-0.735) | 0.979 (0.966-0.992) | 3.52 | 0.18 |
| 32 | 260,064 | 108,216 | 368,280 | 15 | 392,761 | 270,736 | 0.782 (0.775-0.787) | 0.952 (0.936-0.955) | 3.78 | 0.18 |
| 64 | 279,912 | 108,344 | 388,256 | 16 | 436,340 | 541,372 | 0.906 (0.899-0.913) | 0.92 (0.911-1.111) | 4.04 | 0.2 |

#### The prover's rate settings

| Operations | `logInvRate` | Native proof bytes | Guest-opening bytes | Envelope bytes | Staging transactions | Staging gas | `validateSignatures` gas, as a transaction | Proving s, median (range) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 199,248 | 107,224 | 306,472 | 13 | 66,663,839 | 6,744,007 | 1.303 (0.894-1.391) |
| 1 | 2 | 150,168 | 107,480 | 257,648 | 11 | 56,110,466 | 5,521,473 | 0.653 (0.65-0.671) |
| 1 | 3 | 127,476 | 106,936 | 234,412 | 10 | 51,077,330 | 5,167,391 | 0.728 (0.677-0.855) |
| 1 | 4 | 118,620 | 107,704 | 226,324 | 10 | 49,330,354 | 5,036,603 | 0.696 (0.683-0.699) |
| 64 | 1 | 280,448 | 106,904 | 387,352 | 16 | 84,437,624 | 11,976,290 | 1.031 (0.904-1.039) |
| 64 | 2 | 198,600 | 107,064 | 305,664 | 13 | 66,643,887 | 7,268,365 | 0.985 (0.983-1.022) |
| 64 | 3 | 169,668 | 107,672 | 277,340 | 12 | 60,468,484 | 6,778,645 | 1.151 (1.146-1.152) |
| 64 | 4 | 154,120 | 107,416 | 261,536 | 11 | 57,001,206 | 6,551,793 | 1.489 (1.478-1.537) |

#### One signature for eight calls, Ethereum rules (Anvil v1.9.0, osaka)

| Verifier | One call, one operation: gas | Eight calls, one operation: gas | Gas per call | Packed operation bytes, one call | Packed operation bytes, eight calls |
|---|---:|---:|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 415,953 | 465,151 | 58,143 | 8,416 | 10,176 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 344,227 | 368,514 | 46,064 | 8,416 | 10,176 |
| ECDSA (`ECDSAValidator`), for comparison | 132,572 | 181,394 | 22,674 | 736 | 2,496 |

#### One signature for eight calls, Nitro (v3.12.2)

| Verifier | One call, one operation: gas | Eight calls, one operation: gas | Gas per call | Packed operation bytes, one call | Packed operation bytes, eight calls |
|---|---:|---:|---:|---:|---:|
| Solidity (`LeanSphincsVerifierEVM`) | 415,953 | 439,995 | 54,999 | 8,416 | 10,176 |
| Stylus direct verifier | 364,047 | 388,473 | 48,559 | 8,416 | 10,176 |
| Solidity, unrolled (`LeanSphincsVerifierUnrolled`) | 344,136 | 368,354 | 46,044 | 8,416 | 10,176 |
| ECDSA (`ECDSAValidator`), for comparison | 132,572 | 156,406 | 19,550 | 736 | 2,496 |

#### One operation by signature size, no verification, Ethereum rules (Anvil v1.9.0, osaka)

| Signature field bytes | `validateUserOp` gas | Operation gas, fresh account | Operation gas, active account | Transaction calldata bytes | Packed operation bytes | EIP-7623 floor |
|---|---:|---:|---:|---:|---:|---:|
| 7,776 | 31,192 | 341,560 | 341,590 | 8,548 | 8,416 | 341,590 |
| 5,736 | 28,674 | 260,470 | 260,500 | 6,532 | 6,400 | 260,500 |

Both operations cost exactly their floor: without verification, execution is below it.

#### One operation by signature size, no verification, Nitro (v3.12.2)

| Signature field bytes | `validateUserOp` gas | Operation gas, fresh account | Operation gas, active account | Transaction calldata bytes | Packed operation bytes |
|---|---:|---:|---:|---:|---:|
| 7,776 | 31,192 | 258,357 | 224,169 | 8,548 | 8,416 |
| 5,736 | 28,674 | 223,409 | 189,221 | 6,532 | 6,400 |

#### Limits met

{
 "nitroTransactionLimit": {
  "largestAcceptedCalldataBytes": 84882,
  "smallestRefusedCalldataBytes": 85019,
  "refusal": "cast failed"
 },
 "inline": [
  {
   "operations": 1,
   "logInvRate": 4,
   "envelopeBytes": 226324,
   "transactionCalldataBytes": 227364,
   "rejected": "{\"schema_version\":1,\"success\":false,\"data\":null,\"errors\":[{\"level\":\"error\",\"code\":\"cast.error\",\"message\":\"server returned an error response: error code -32000: oversized data\"}],\"warnings\":[]}"
  },
  {
   "operations": 64,
   "logInvRate": 4,
   "envelopeBytes": 261536,
   "transactionCalldataBytes": 308932,
   "rejected": "{\"schema_version\":1,\"success\":false,\"data\":null,\"errors\":[{\"level\":\"error\",\"code\":\"cast.error\",\"message\":\"server returned an error response: error code -32000: oversized data\"}],\"warnings\":[]}"
  }
 ]
}
