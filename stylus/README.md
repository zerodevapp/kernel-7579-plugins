# Stylus verifiers

The leanSPHINCS verifiers for Arbitrum Stylus, copied from
[project-sphincs](https://github.com/zerodevapp/project-sphincs) at the revision in
`../upstream.lock`. The crates are that revision's files, byte for byte;
`../test/formal/check_lean_sphincs_aggregate_backend.py` checks this. The scripts are adapted to
this repository's layout and lockfile.

| Path | What it is |
|---|---|
| `direct-verifier/` | `ILeanSphincsVerifier` in Wasm: leanVM's `lean_sphincs::verify` on one signature |
| `aggregate-verifier/` | `ILeanSphincsAggregateVerifier` in Wasm: checks a leanVM proof that every claim in a statement has a signature. Reads a proof from calldata, or from contract code through `src/transport.rs` |
| `aggregate-verifier/upstream/` | The patch applied to leanVM's verifier, and its manifest |
| `guest-export/` | Native tool: derives the guest program's commitment, and adds to a native proof the openings the aggregate verifier needs |
| `scripts/` | Local Nitro chain, deployment, and proof staging |

The modules in `../src` call these through `ILeanSphincsVerifier` and
`ILeanSphincsAggregateVerifier`. `LeanSphincsVerifierEVM` implements the first in the EVM. The
second has no EVM implementation.

## Build and test

Needs the Rust toolchain in each crate's `rust-toolchain.toml` with the `wasm32-unknown-unknown`
target, and, to deploy, `cargo-stylus` at the stylus-sdk revision the crates pin.

```sh
stylus/scripts/prepare-verifier.sh    # fetch leanVM and write the patched verifier to .local/
(cd stylus/direct-verifier && cargo test --locked)
(cd stylus/aggregate-verifier && cargo test --locked)
```

## Local Nitro

```sh
export NITRO_PORT=18549 NITRO_CONTAINER=sphincs-nitro-aggregate
export NITRO_RPC_URL=$(stylus/scripts/nitro-local.sh)     # needs Docker
stylus/scripts/setup-aggregate-local.sh
stylus/scripts/deploy.sh direct-verifier
stylus/scripts/deploy.sh aggregate-verifier
```

`scripts/stage-proof.py` publishes a proof in contract code and prints the locator the
aggregate verifier reads it by. The native prover that makes the proofs is project-sphincs's
`crates/native` and is not copied here, so `../test/formal/run_lean_sphincs_nitro.py` and
`bench_lean_sphincs_aggregation.py` take a project-sphincs checkout.

What is checked about these verifiers, and what is assumed, is in
[`../test/formal/README.md`](../test/formal/README.md#aggregate-backend-review).
