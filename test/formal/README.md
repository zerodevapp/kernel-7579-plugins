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

The integration reference in `upstream.lock` identifies the Stylus backend in `project-sphincs`, its guest commitment, and its pinned Kernel and EntryPoint. That project provides a local Nitro integration with real proofs. To run its Rust verifier core against a newly generated two-claim proof and test rejection of changes to keys, digests, membership, record order, and proof bytes, pass a checkout of `project-sphincs` at the pinned commit.

```sh
python3 test/formal/check_lean_sphincs_aggregate_backend.py /path/to/project-sphincs
```

The host check executes the pinned backend's proof verifier. It leaves the deployed Wasm and Nitro's proof-chunk transport outside the test. Deployment-level authorization still requires binding those components to the claims authorized by Kernel and EntryPoint and proving the backend's soundness assumptions.

## Kernel and EntryPoint integration

`test/integration/LeanSphincsKernelAggregate.t.sol` runs aggregate authorization through the real Kernel and the real EntryPoint. Kernel is deployed from creation code compiled by its own repository at the pinned revision. One account has the leanSPHINCS validator as its root. The other has a root permission made of a policy and the leanSPHINCS signer. Each sends one compact operation. The suite runs once with the Solidity modules and once with the Verity builds, at the same addresses.

The fixture holds a real leanVM proof of leanSPHINCS signatures over exactly the two claims those operations make. The generator asks the test for the claims, signs them with two public test seeds, proves them with the pinned native prover, and runs the proof through the pinned Stylus backend's Rust core with the same tamper checks as the host check above.

```sh
python3 test/formal/generate_lean_sphincs_kernel_fixture.py kernel /path/to/kernel
python3 test/formal/generate_lean_sphincs_kernel_fixture.py proof /path/to/project-sphincs
```

The suite checks that the claims derived from the installed keys and `EntryPoint.getUserOpHash` are the proven statement, and that both operations execute through `handleAggregatedOps` in either order. It checks rejection of compact signatures through `handleOps`, of a policy denial while the claims still match, of the policy and signer elements swapped, and of a changed operation, key, aggregator, proof, batch, or consumed nonce. Every rejection leaves the counter, the nonces, and the beneficiary unchanged.

One assumption is labelled in the test. The EVM cannot run the Stylus backend, so `HostVerifiedAggregate` stands in for it and accepts only the claims and proof that the backend's Rust core accepted when the fixture was generated. The suite therefore shows what the accounts, Kernel, the aggregator, and EntryPoint do with a statement the backend accepts. The backend deployed as Wasm on Nitro, and its proof-chunk transport, are outside it. Any change to the order of deployments in `setUp` changes the addresses and the claims, and the first test then asks for the fixture to be regenerated.

## Run on Nitro

`test/formal/run_lean_sphincs_nitro.py` runs the same two accounts and operations on a local Nitro development chain, with the pinned Stylus verifiers in place of the EVM adapter. It deploys the verifiers, the EntryPoint, Kernel, this repository's aggregator and modules, proves the claims the accounts make there, stages the proof in contract code for the backend's chunk transport, and sends the batch through `handleAggregatedOps`.

```sh
NITRO_RPC_URL=http://127.0.0.1:18549 python3 test/formal/run_lean_sphincs_nitro.py /path/to/project-sphincs
```

`lean_sphincs_nitro_run.json` records one run: the Nitro client and ArbOS version, the verifiers' addresses, code hashes and Wasm hashes, the guest commitment, the contract addresses, the claims, the proof and its staging transactions, and the receipt. In that run the batch executed and both counters changed. Before it, `eth_call` showed the chain rejecting compact signatures through `handleOps`, a policy denial with matching claims, a changed operation, part of the batch, and a locator with another proof hash. After it, the same batch failed on the consumed nonce.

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

An accepted `(claims, proof)` means a leanSPHINCS signature exists for every claim only under assumptions this repository does not establish:

- leanVM's execution argument and WHIR opening argument are sound at the pinned parameters.
- Replacing the direct bytecode evaluation by one authenticated opening preserves that soundness. This is the patch's own change and has no upstream review.
- The guest program accepts a public input only when it has verified a signature for every record in the hashed claim list. The guest is leanVM's `aggregation::unified_guest` and was not read here.
- The native prover, the exporter and the backend agree on the statement layout. The host check and the Nitro run exercise this on real proofs.

The wrapper, heap-sort, and duplicate-check proofs link their inductive models to the Solidity and Yul source spans recorded by the compiler. They prove the parser's local transition equivalence, the sorting and serialization invariants, and the linear-probing invariants. They rely on Solidity's checked arithmetic and tuple assignment semantics and the library receiving compiler-allocated arrays. The compiled-bytecode interpreter applies to the direct verifier alone.

Halmos models Keccak without collisions for the dispatch and aggregation checks. The direct equivalence proof requires only that both implementations use the same hash function. It does not prove cryptographic security of the signature scheme or proof system.

`verity/` holds a second, independent line of proof in Lean; see `verity/README.md`.

- A verifier written in Verity is proved to compute a Lean specification of leanSPHINCS verification for every input. The Solidity `LeanSphincsVerifierEVM` is tied to that verifier by differential tests, not by proof.
- The aggregator's heap sort is proved correct for every batch size on a hand transcription, and tested against `claimsFor` up to 256 operations.
