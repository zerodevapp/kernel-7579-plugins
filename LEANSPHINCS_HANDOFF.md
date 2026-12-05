# leanSPHINCS formal verification handoff

Continue the production verification of leanSPHINCS authorization in `zerodevapp/kernel-7579-plugins`. The next deliverable is the authorization check that starts with an aggregate proof and ends with successful execution through the real Kernel and EntryPoint. The verifier, parser, sorter, and backend checks below provide the components for that work.

## Worktrees

- Start on `feat/lean-sphincs` in `kernel-7579-plugins`. The branch containing this handoff adds the newer proofs, CI workflow, upstream lockfile, and boundary tests to `387b71f`. [Published baseline](https://github.com/zerodevapp/kernel-7579-plugins/commit/387b71f0a5e6cd5301a568f22b0d29c2337fd3f8)
- `.claude/worktrees/lean-sphincs-verity` is a separate clean worktree on `feat/lean-sphincs-verity` at `a3597ae`, with `ef346ec` below it. It contains Lean/Verity signer and validator builds, a verifier proof, a heap-sort proof, and differential and mutation tests. Its ERC-4337 test uses a minimal account. Review these commits before duplicating work or integrating the branches. [Verity README](.claude/worktrees/lean-sphincs-verity/verity/README.md)
- Continue with aggregate authorization. The integration entries in `upstream.lock` identify the reproducibility baseline. Use the owner’s selected Kernel revision when recording evidence for a deployment.

## Verified evidence

| Area | Verified result and scope |
| --- | --- |
| Solidity direct verifier | Z3 checked both the production Yul AST and the compiled runtime for `verify` with symbolic ABI offsets, lengths, key, digest, and signature bytes. The bytecode check compares every Keccak preimage and the return value with an independent transcription of the pinned Rust verifier. It covers wrong lengths, each WOTS+C rejection path, all three layers, and bytes outside the signature. The model assumes a valid ABI call, zero call value, and sufficient gas. The opcode model and Rust transcription are trusted. |
| Native reference | The transcription agreed with the known-answer test and all 36 frozen native fixtures. A machine-checked link from the transcription to the Rust implementation remains open. |
| Claims and permission wrappers | The source-linked inductive checks passed for canonical `bytes[]` wrappers with 1–32 parts and up to 64 KiB, and for sorting, serialization, and digest uniqueness with up to 256 arbitrary claims. Foundry also passed the exact wrapper limits and a 256-operation batch with the real EntryPoint hash. |
| Signer and module | Certora proved the signer’s installed count tracks actual installed permission slots through arbitrary successful transactions. It also checked cross-account and replacement isolation. The 22 scoped Halmos checks passed with no truncated loops or blocked paths. |
| Real aggregate proof | The pinned Stylus verifier’s Rust core accepted a freshly generated two-claim proof with authenticated guest openings. It rejected changes to the key, digest, record order, batch membership, and proof bytes. This execution covers the native host path. Deployed Wasm and Nitro’s proof-chunk transport require separate evidence. |
| Build and CI | The latest Foundry run passed 704 tests across 36 suites. The workflow script passed locally with Foundry 1.9.0, Halmos 0.3.3, Python 3.12.12, and Z3 4.12.6.0. Check GitHub Actions for the run on the handoff commit. |

The verified deployed-bytecode fingerprint for `LeanSphincsVerifierEVM` is `0xb6f61daa3d6375a16889aea953193f81acfb58fc8a9f5b6073b201cecabc1232`. The main commands and trust boundaries are in the [verification README](test/formal/README.md). Certora results are available for the [verifier length guard](https://prover.certora.com/output/3606101/766c7f5e8ea4483c999d96dfad63db35) and the [signer invariants](https://prover.certora.com/output/3606101/1fac805b85094076a5a2a3eda3e91209).

## Exact aggregate target

- The `zerodevapp/project-sphincs` reference is pinned to `f72f7d6e57393b61b0fc4511c927471484178067`. Its backend lives at `stylus/aggregate-verifier`, with the statement in `src/statement.rs`, the inline verifier in `src/lib.rs`, and chunk transport in `src/transport.rs`. The native prover and guest exporter are needed for the host check. The project’s local Nitro scenario is `scripts/local-example.sh stylus`. [Pinned project](https://github.com/zerodevapp/project-sphincs/tree/f72f7d6e57393b61b0fc4511c927471484178067)
- The baseline pins leanVM `de5d74a5ae9ce2390113fb0f6f83281fd357b3bb`, Kernel `c960b42d2ed4adb0d5328f6e762962debdf8e57a`, and EntryPoint `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`. The guest IV and WHIR commitment are recorded in [upstream.lock](upstream.lock).
- The last environment check found `cargo-stylus` and the Rust toolchain. Docker and a local Nitro runtime were unavailable in that check. For a fresh session, verify the available execution environment and the chosen deployed runtime hashes.

## Next implementation

1. Build a replayable integration harness with the real Kernel and EntryPoint. Use two accounts, one with the leanSPHINCS root validator and one with a root permission containing a signer and a policy. Derive claims independently from installed public keys and `EntryPoint.getUserOpHash`. Reuse the host verifier runner to generate and validate a genuine proof for those exact claims. An EVM test adapter can carry the host-verified tuple for this stage. Label that assumption in the results.
2. Check successful execution through `handleAggregatedOps`, rejection of compact signatures through `handleOps`, rejection when a policy denies while the proof claims still match, and rejection on a changed operation, key, aggregator, proof, or consumed nonce. Compare post-state and confirm the policy gets its own wrapper element. Keep these checks on the actual kernel paths, since the earlier Verity integration uses a minimal account.
3. Run the same case against the exact Stylus backend on Nitro, including chunk transport. Record runtime hashes, chain ID, backend address, guest commitment, and receipts. Review the patched leanVM verifier’s execution and opening checks and prove the correspondence between an accepted statement and witnesses for every final claim. Compose that result with the account verdict, policy checks, and EntryPoint’s aggregator equality check. Treat the integration tests and the deployed-code theorem as distinct evidence.
4. Reconcile the Verity branch and the working-tree proofs. Preserve the current bytecode verifier check, which targets the Solidity runtime directly. Run the CI workflow on the resulting commit and retain its proof logs and runtime fingerprint.

## Rerun now

From the plugin repository root, install `test/formal/lean_sphincs_requirements.txt` in the Python environment used for the run. Set `PROJECT_SPHINCS_CHECKOUT` to the path of the pinned checkout before running the host check.

```sh
bash test/formal/run_lean_sphincs.sh /tmp/lean-sphincs-proof-results

python3 test/formal/check_lean_sphincs_aggregate_backend.py "$PROJECT_SPHINCS_CHECKOUT"
```

The local runner writes per-proof logs and Halmos JSON to the results directory. With a prepared dependency cache, the host check also runs with `CARGO_NET_OFFLINE=true`.
