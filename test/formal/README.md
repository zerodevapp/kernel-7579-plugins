# leanSPHINCS verification

Run from the repository root with Foundry and Python. The workflow pins Foundry and Python and uploads the proof logs, Halmos path counts, and deployed-bytecode fingerprint. Use a Python environment with the versions in `lean_sphincs_requirements.txt`.

```sh
python3 -m pip install -r test/formal/lean_sphincs_requirements.txt
bash test/formal/run_lean_sphincs.sh /tmp/lean-sphincs-results
```

Certora checks the EVM verifier's rejection of non-7,740-byte signatures over a symbolic length and checks that an oversized signature can reach the rejection path. Run it with `certora-cli`, `solc8.30` on `PATH`, and a Certora account.

```sh
certoraRun certora/LeanSphincsVerifierEVM.conf --wait_for_results all
certoraRun certora/LeanSphincsSigner.conf --wait_for_results all
```

| Target | Properties checked | Scope |
| --- | --- | --- |
| `LeanSphincsSigner`, `LeanSphincsValidator`, and inherited `LeanSphincsModule` | Account and permission isolation, install/replace/uninstall/reinstall, initialization, UserOperation routing, ERC-1271 authorization, and exact verifier call arguments | Halmos lifecycle traces use two permissions. Certora proves by induction that the signer count equals the sum of changes to actual installed bits from empty constructor storage and checks account isolation for arbitrary calls. Dispatch uses a verifier model that compares the key, domain-separated digest, and witness. |
| `LeanSphincsEncoding` | Envelope profile, modes and public key decoding, compact round trip, lane separation, canonical offsets and zero padding | Invariant proofs cover the canonical ABI wrapper and final-element slice for 1–32 parts, with arbitrary length words, offsets, and padding. Envelope checks use symbolic headers at lengths 36 and 7,776. |
| `LeanSphincsAggregator` | Compaction after successful direct verification, preservation of policy bytes, compact-only claims, sorting and membership, duplicate digest rejection, proof and statement binding, disallowed lanes and EIP-7702 markers, batch bounds, native-only proving, and stake controller access | Invariant proofs cover heap sort, serialization and digest uniqueness for up to 256 arbitrary rows. Halmos tests backend binding with a symbolic nonce, key, and proof. Foundry also exercises the real EntryPoint hash with a 256-operation batch. |
| `LeanSphincsVerifierEVM` | Wrong-length rejection, WOTS+C digit summation, digest index extraction, all Keccak inputs, and the final verifier result | Z3 compares both the production Yul and the deployed EVM bytecode to an independent byte-level transcription of the pinned Rust verifier. Certora separately checks wrong-length rejection. Foundry exercises the compiled bytecode with known-answer and native reference vectors. |

## Direct verifier proof boundary

The equivalence check covers arbitrary public keys, messages, all 7,740 signature bytes, scratch contents, and calldata outside the signature. It proves equality of every paired Keccak preimage before assigning a shared, arbitrary hash result. It checks both sides' WOTS+C acceptance predicates and the return value for each of the three early exits and the path through all layers. This also checks that the overlapping word writes and reads beyond the last signature node cannot change any hash input or the result. The reference agrees with the frozen native fixtures when run with concrete Keccak.

The bytecode check starts at the deployed runtime's ABI dispatcher and interprets the EVM instructions for calls to `verify` with zero value and sufficient gas. Calldata length, the dynamic offset, and all decoded inputs are symbolic. The model allows prefix or tail bytes to alias fixed ABI fields, since it proves the result over the larger set of independent decoded inputs. For every admissible length other than 7,740 it proves the returned word is zero. For 7,740 bytes it proves the complete reference result, canonical ABI return encoding, and every hash input directly from the deployed runtime. Unsupported opcodes, unresolved branches, truncated execution, and solver timeouts fail the check.

`lean_sphincs_verity_yul.py` runs the same comparison on the Yul that Verity generates for its verifier, for every 7,740-byte signature and each of the four codeword outcomes. `verity/` proves in Lean that the Verity verifier computes a Lean specification of leanSPHINCS verification. The two results relate that specification to this reference for every input, given that Verity's compiler preserves the contract's meaning. They also relate the two verifier contracts to each other for every input rather than on test vectors. The Verity check covers the body of `verify` as solc's Yul AST reports it. Verity's ABI decoder and the bytecode solc produces from the Yul are not modeled.

The opcode model and the independent Rust transcription are part of the trusted proof implementation. The runtime fingerprint identifies the exact artifact checked. A machine proof relating the reference transcription to the native Rust implementation remains open.

## Aggregate verification target

The Stylus backend, the guest export tool and the native prover are in `stylus/`, copied from `project-sphincs` at the revision in `upstream.lock`, which also records the guest commitment and the pinned Kernel and EntryPoint. The host check below generates a two-claim proof, runs the backend's Rust verifier core on it, and tests rejection of changes to keys, digests, membership, record order, and proof bytes.

```sh
python3 test/formal/check_lean_sphincs_aggregate_backend.py                             # the crates in stylus/
python3 test/formal/check_lean_sphincs_aggregate_backend.py /path/to/project-sphincs    # the pinned checkout, and that stylus/ is a copy of it
```

The host check executes the pinned backend's proof verifier. It leaves the deployed Wasm and Nitro's proof-chunk transport outside the test. Deployment-level authorization still requires binding those components to the claims authorized by Kernel and EntryPoint and proving the backend's soundness assumptions.

## Kernel and EntryPoint integration

`test/integration/LeanSphincsKernelAggregate.t.sol` runs aggregate authorization through the real Kernel and the real EntryPoint. Kernel is deployed from creation code compiled by its own repository at the pinned revision. One account has the leanSPHINCS validator as its root. The other has a root permission made of a policy and the leanSPHINCS signer. Each sends one compact operation. The suite runs once with the Solidity modules and once with the Verity builds, at the same addresses.

The fixture holds a real leanVM proof of leanSPHINCS signatures over exactly the two claims those operations make. The generator asks the test for the claims, signs them with two public test seeds, proves them with the pinned native prover, and runs the proof through the pinned Stylus backend's Rust core with the same tamper checks as the host check above.

```sh
python3 test/formal/generate_lean_sphincs_kernel_fixture.py kernel /path/to/kernel
python3 test/formal/generate_lean_sphincs_kernel_fixture.py proof
```

The suite checks that the claims derived from the installed keys and `EntryPoint.getUserOpHash` are the proven statement, and that both operations execute through `handleAggregatedOps` in either order. It checks rejection of compact signatures through `handleOps`, of a policy denial while the claims still match, of the policy and signer elements swapped, and of a changed operation, key, aggregator, proof, batch, or consumed nonce. Every rejection leaves the counter, the nonces, and the beneficiary unchanged.

One assumption is labelled in the test. The EVM cannot run the Stylus backend, so `HostVerifiedAggregate` stands in for it and accepts only the claims and proof that the backend's Rust core accepted when the fixture was generated. The suite therefore shows what the accounts, Kernel, the aggregator, and EntryPoint do with a statement the backend accepts. The backend deployed as Wasm on Nitro, and its proof-chunk transport, are outside it. Any change to the order of deployments in `setUp` changes the addresses and the claims, and the first test then asks for the fixture to be regenerated.

## Run on Nitro

`test/formal/run_lean_sphincs_nitro.py` runs the same two accounts and operations on a local Nitro development chain, with the pinned Stylus verifiers in place of the EVM adapter. It deploys the verifiers, the EntryPoint, Kernel, this repository's aggregator and modules, proves the claims the accounts make there, stages the proof in contract code for the backend's chunk transport, and sends the batch through `handleAggregatedOps`.

```sh
NITRO_RPC_URL=http://127.0.0.1:18549 python3 test/formal/run_lean_sphincs_nitro.py
```

Before proving, the run checks the deployment against this repository: the aggregator's, validator's and signer's code are what the sources compile to with these constructor arguments, both accounts are proxies of the pinned Kernel implementation, and each account's root and installed key are the intended ones. `lean_sphincs_nitro_run.json` records one run: the Nitro client and ArbOS version, the verifiers' addresses, code hashes and Wasm hashes, the guest commitment, the contract addresses, the claims, the proof and its staging transactions, and the receipt. In that run the batch executed and both counters changed. Before it, `eth_call` showed the chain rejecting compact signatures through `handleOps`, a policy denial with matching claims, a changed operation, part of the batch, and a locator with another proof hash. After it, the same batch failed on the consumed nonce.

The policy denial failed at the account with `AA24`, after the Stylus verifier had accepted the proof in the same call. The changed operation, the partial batch and the forged locator failed in the verifier with `SignatureValidationFailed`.

This is one run on a development chain with a public key as the only funded account. It shows the deployed Wasm and the chunk transport accept and reject as the host check predicts for these cases. It is not a proof about the deployed code.

## Aggregate backend review

This is a reading of the pinned backend, `stylus/aggregate-verifier` with `upstream/verifier.patch` applied to leanVM's verifier. It records what the code checks. Nothing in this section is machine-checked.

The patch makes three changes to the verifier.

- `Bytecode` can take an evaluator in place of the program. `Bytecode::from_fixed_program` builds one from a length, the Fiat-Shamir IV, and a closure, and `evaluate` then returns whatever the closure returns. The patch states that the caller must bind the evaluator to the program.
- `verify_fixed_openings` checks a WHIR opening proof of a fixed multilinear at one or two points against an expected root. The points and values enter that transcript through its public input.
- On Wasm, full Keccak-256 hashes go to the host and the transcript keeps leanVM's Keccak-f.

The backend's `verify` uses them as follows.

1. It rejects a proof over 1 MiB and claims that are not 1 to 256 strictly increasing 64-byte records. Strictly increasing records are sorted and distinct, which is what the aggregator's sort and duplicate check produce.
2. It reads the deferred point and the execution proof from the native proof, then a bus point, a bus value, a deferred value, and the opening proof.
3. It checks the opening proof against `GUEST_WHIR_ROOT` for the bus point and, unless the deferred point is the zero vertex, for the deferred point. At the zero vertex it requires the deferred value to be zero, the guest's first word.
4. It builds the bytecode from `GUEST_IV` with an evaluator that returns the bus value at the bus point and fails anywhere else. The execution transcript chooses its own evaluation point, so the supplied bus point must be that point.
5. It verifies the execution against the statement `keccak(GUEST_IV, keccak(""), keccak(claims), 0, deferred point, deferred value)`.

So the evaluator is bound to the program by step 3, as the patch requires, and the claims enter only through the statement in step 5. `check_lean_sphincs_aggregate_backend.py` checks that `GUEST_IV` and `GUEST_WHIR_ROOT` in the backend's source are the values in `upstream.lock`, and that the pinned exporter derives that root from leanVM's guest.

### What leanVM proves, and what is left

leanVM carries Lean 4 proofs of its own, in `formal/` at the pinned revision. Its end statements (`formal/Statement/Theorems.lean`, `Corollaries.lean`) are stated in the random-permutation model for Keccak-f and were not rebuilt for this repository.

| leanVM statement | What it gives here |
|---|---|
| `LeanVM.KnowledgeSoundness` | An accepted proof has a valid execution of the program on the public input, except with probability `(Q + 2^14) 2^-125` plus a quadratic term, for `Q` permutation queries. |
| `LeanVM.Node.GuestKnowledgeSoundness`, `NodeRelation` | A valid execution of the aggregation guest decodes to a statement and a witness in which every leanSPHINCS claim is held by a signature that `Sphincs.verifyWithKeccak` accepts, or by a child proof's claim. |
| `LeanVM.Node.StatementDigestBinds` | The public input binds the IV and the statement, up to a Keccak-256 collision. |
| `AggregateSound` | The three above, composed, for the verifier that recomputes the bytecode evaluation. |
| `Sphincs.LeanSphincsStronglyUnforgeable` | leanSPHINCS is strongly unforgeable for one key, up to 1,182,000,000 signatures. |

So the statement the review asked for, that an accepted `(claims, proof)` implies a signature for every claim, is proved upstream for one aggregation step and for leanVM's own verifier. What separates that from this backend:

1. **The patch.** leanVM's verifier, and `AggregateSound`, evaluate the bytecode multilinear themselves. The backend takes the two evaluations from a WHIR opening against `GUEST_WHIR_ROOT` (steps 3 and 4 above). That this is as sound as recomputing them is not proved anywhere. It needs the opening to bind to the committed multilinear, and the commitment to be the guest's, which `check_lean_sphincs_aggregate_backend.py` checks by deriving the root.
2. **Recursion.** leanVM's theorems cover one step. The backend accepts a proof with children: a nonzero deferred point. leanVM's `LIMITATIONS.md` states that soundness across levels follows from its Keccak assumption at each level and not from a theorem. A deployment that only ever needs one level could reject a nonzero deferred point; the pinned backend does not.
3. **Rust and Lean.** leanVM tests its Rust verifier and prover against the Lean statements and does not prove them equal. The backend is that Rust, patched, compiled to Wasm.
4. **Two definitions of verification.** leanVM's guest theorem speaks of `Sphincs.verifyWithKeccak`. This repository's verifiers are proved against `verity/`'s `VerifierSpec.verify` and the Python reference. All three agree with leanVM's Rust on vectors. No proof relates leanVM's definition to the other two.
5. **The statement layout.** The backend's `aggregate_statement` must be leanVM's `statementDigest`. The host check and the Nitro runs show honest proofs verify, so the two agree on those inputs.

`verity/LeanSphincs/Authorization.lean` states the whole chain as a Lean theorem, with the backend's soundness as a named hypothesis.

## Proof engine tests

The Z3 checks are only as good as the interpreters they run on. `lean_sphincs_proof_engine.py` tests those.

```sh
python3 test/formal/lean_sphincs_proof_engine.py                # everything, about an hour
python3 test/formal/lean_sphincs_proof_engine.py interpreter    # one minute
```

- **The EVM interpreter as a plain EVM.** With concrete calldata and real Keccak, the interpreter of `lean_sphincs_bytecode.py` runs the compiled verifier on the known answer, the 36 native vectors, and damaged copies of the valid ones. It returns the native verdict on every vector and the reference's answer on every damaged copy, 149 calls in all. Foundry runs the same vectors on a real EVM.
- **Source mutants.** 16 changes of `LeanSphincsVerifierEVM.sol`, each compiled as the contract is. The Yul check and the bytecode check each reject every one.
- **Bytecode mutants.** One PUSH immediate of the compiled runtime changed in place, which keeps every jump destination, for every twelfth PUSH: 14 mutants. The bytecode check rejects 11. It accepts 3, each equivalent for the calls the proof covers; `EQUIVALENT_PUSHES` in the script gives the reason for each.
- **Verity mutants.** 10 changes of the Yul generated from the Verity verifier. `lean_sphincs_verity_yul.py` rejects every one.

A rejected source mutant often fails the bytecode check at a cut point rather than at a hash, because the change moves the code. The bytecode mutants are there for that reason: they keep the layout, and most fail at a hash comparison or the final answer.

## Aggregation benchmark

`bench_lean_sphincs_aggregation.py` measures one operation each from `n` real Kernel accounts on the local Nitro chain, sent once through `handleOps` with a signature per operation and once through `handleAggregatedOps` with one proof. `lean_sphincs_aggregation_bench.json` holds the run.

| Operations | Direct gas per operation | `handleAggregatedOps` gas | Proof staging gas | Direct bytes | Aggregated bytes | of which proof | Proving, seconds |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 364,327 | 6,733,865 | 67,480,284 | 8,548 | 311,572 | 310,224 | 0.6 |
| 2 | 318,627 | 6,933,650 | 70,257,740 | 16,996 | 324,964 | 322,880 | 0.6 |
| 4 | 304,307 | 7,079,938 | 73,489,883 | 33,892 | 341,348 | 337,792 | 0.6 |
| 8 | 297,154 | 8,330,571 | 71,848,917 | 67,680 | 336,336 | 329,836 | 0.7 |
| 16 | 280,072 | 9,811,309 | 72,628,680 | 135,360 | 345,628 | 333,240 | 0.7 |
| 32 | 280,123 | 11,582,553 | 80,519,695 | 270,720 | 393,564 | 369,336 | 0.7 |
| 64 | 280,088 | 16,390,038 | 84,561,340 | 541,440 | 435,716 | 387,936 | 0.9 |

One call to `verify`, as `eth_estimateGas` reports it for a transaction: 244,787 gas for the Stylus direct verifier and 303,773 for `LeanSphincsVerifierEVM`, both including the transaction's own cost for 7.7 KiB of calldata.

Per operation:

| Operations in the batch | Direct | Aggregated, verification only | Aggregated, with proof staging | Direct | Aggregated, with the proof |
|---:|---:|---:|---:|---:|---:|
| | **gas per operation** | **gas per operation** | **gas per operation** | **bytes per operation** | **bytes per operation** |
| 1 | 364,327 | 6,733,865 | 74,214,149 | 8,548 | 311,572 |
| 2 | 318,627 | 3,466,825 | 38,595,695 | 8,498 | 162,482 |
| 4 | 304,307 | 1,769,984 | 20,142,455 | 8,473 | 85,337 |
| 8 | 297,154 | 1,041,321 | 10,022,436 | 8,460 | 42,042 |
| 16 | 280,072 | 613,207 | 5,152,499 | 8,460 | 21,602 |
| 32 | 280,123 | 361,955 | 2,878,195 | 8,460 | 12,299 |
| 64 | 280,088 | 256,094 | 1,577,365 | 8,460 | 6,808 |

Gas is Nitro execution gas on a development chain whose parent-chain data price is set to zero, so it leaves out what publishing calldata costs. The bytes columns are what an operator has to publish. Direct batches above 8 operations do not fit one transaction, so their per-operation figure is measured on 8.

- **Verification alone** is cheaper aggregated from somewhere between 32 and 64 operations: `handleAggregatedOps` costs about 6.6M gas plus 153k per operation, against about 280k per operation directly.
- **With the proof staged in contract code**, as the backend's chunk transport needs for a proof this size, aggregation does not break even within the 256-operation limit. Staging costs 67M to 85M gas a batch, almost all of it the code deposit for 310 to 390 KiB.
- **In bytes published**, aggregation is smaller from somewhere between 32 and 64 operations: a proof of 303 to 379 KiB and about 750 bytes per operation, against about 8.5 KiB per operation.
- **Proving** took under a second for every size on 14 cores.

One run each. The proof size is not monotone in `n`, so the crossover points are approximate.

The wrapper, heap-sort, and duplicate-check proofs link their inductive models to the Solidity and Yul source spans recorded by the compiler. They prove the parser's local transition equivalence, the sorting and serialization invariants, and the linear-probing invariants. They rely on Solidity's checked arithmetic and tuple assignment semantics and the library receiving compiler-allocated arrays. The compiled-bytecode interpreter applies to the direct verifier alone.

Halmos models Keccak without collisions for the dispatch and aggregation checks. The direct equivalence proof requires only that both implementations use the same hash function. It does not prove cryptographic security of the signature scheme or proof system.

`verity/` holds a second, independent line of proof in Lean; see `verity/README.md`.

- A verifier written in Verity is proved to compute a Lean specification of leanSPHINCS verification for every input. The Solidity `LeanSphincsVerifierEVM` is tied to that verifier by differential tests, not by proof.
- The aggregator's heap sort is proved correct for every batch size on a hand transcription, and tested against `claimsFor` up to 256 operations.
