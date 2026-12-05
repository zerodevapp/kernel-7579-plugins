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

The wrapper, heap-sort, and duplicate-check proofs link their inductive models to the Solidity and Yul source spans recorded by the compiler. They prove the parser's local transition equivalence, the sorting and serialization invariants, and the linear-probing invariants. They rely on Solidity's checked arithmetic and tuple assignment semantics and the library receiving compiler-allocated arrays. The compiled-bytecode interpreter applies to the direct verifier alone.

Halmos models Keccak without collisions for the dispatch and aggregation checks. The direct equivalence proof requires only that both implementations use the same hash function. It does not prove cryptographic security of the signature scheme or proof system.

`verity/` holds a second, independent line of proof in Lean; see `verity/README.md`.

- A verifier written in Verity is proved to compute a Lean specification of leanSPHINCS verification for every input. The Solidity `LeanSphincsVerifierEVM` is tied to that verifier by differential tests, not by proof.
- The aggregator's heap sort is proved correct for every batch size on a hand transcription, and tested against `claimsFor` up to 256 operations.
