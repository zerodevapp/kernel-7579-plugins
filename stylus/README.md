# Stylus verifiers

The leanSPHINCS verifiers for Arbitrum Stylus and the native tools around them, copied from
[project-sphincs](https://github.com/zerodevapp/project-sphincs) at the revision in
`../upstream.lock`. Source files are that revision's, byte for byte, which
`../test/formal/check_lean_sphincs_aggregate_backend.py /path/to/project-sphincs` checks.
The scripts are adapted to this repository's layout and lockfile.

| Path | What it is |
|---|---|
| `direct-verifier/` | `ILeanSphincsVerifier` in Wasm: leanVM's `lean_sphincs::verify` on one signature |
| `aggregate-verifier/` | `ILeanSphincsAggregateVerifier` in Wasm: checks a leanVM proof that every claim in a statement has a signature. Reads a proof from calldata, or from contract code through `src/transport.rs` |
| `aggregate-verifier/upstream/` | The patch applied to leanVM's verifier, and its manifest |
| `guest-export/` | Native tool: derives the guest program's commitment, and adds to a native proof the openings the aggregate verifier needs |
| `native/` | Native tool `sphincs`: key generation, signing, and the prover that makes aggregate proofs. project-sphincs's `crates/native`, here as a crate of its own |
| `scripts/` | Reproducible Wasm build, local Nitro chain, deployment, and proof staging |
| `wasm.sha256` | The hashes `scripts/build-wasm.sh` gives |

The modules in `../src` call the verifiers through `ILeanSphincsVerifier` and
`ILeanSphincsAggregateVerifier`. `LeanSphincsVerifierEVM` implements the first in the EVM. The
second has no EVM implementation.

## Build and test

Needs the Rust toolchain in each crate's `rust-toolchain.toml` with the `wasm32-unknown-unknown`
target, and, to deploy, `cargo-stylus` at the stylus-sdk revision the crates pin.

```sh
stylus/scripts/prepare-verifier.sh    # fetch leanVM and write the patched verifier to .local/
(cd stylus/direct-verifier && cargo test --locked)
(cd stylus/aggregate-verifier && cargo test --locked)
(cd stylus/native && cargo build --locked --release)
```

## The Wasm that is deployed

```sh
shasum -a 256 "$(stylus/scripts/build-wasm.sh direct-verifier)"
shasum -a 256 "$(stylus/scripts/build-wasm.sh aggregate-verifier)"
```

A plain `cargo build` gives bytes that depend on where it runs. rustc writes source paths into
panic messages, and Cargo derives symbol names from the path of the aggregate verifier's path
dependency. `build-wasm.sh` copies the sources to one fixed directory, builds there, and maps
that directory and Cargo's home to fixed names. Built from two different checkouts of this
repository on one machine, both verifiers come out identical and hold no build path.

`wasm.sha256` holds the result on macOS on Apple silicon. The fixed directory is under `/tmp`,
whose real path differs on Linux, so a Linux build of the aggregate verifier may hash
differently; that has not been tried. `deploy.sh` builds this way and refuses to deploy a Wasm
whose hash is not the recorded one.

## Local Nitro

```sh
export NITRO_PORT=18549 NITRO_CONTAINER=sphincs-nitro-aggregate
export NITRO_RPC_URL=$(stylus/scripts/nitro-local.sh)     # needs Docker
stylus/scripts/setup-aggregate-local.sh
stylus/scripts/deploy.sh direct-verifier
stylus/scripts/deploy.sh aggregate-verifier
```

`scripts/stage-proof.py` publishes a proof in contract code and prints the locator the
aggregate verifier reads it by. `../test/formal/run_lean_sphincs_nitro.py` and
`bench_lean_sphincs_aggregation.py` drive all of this from the crates here.

What is checked about these verifiers, and what is assumed, is in
[`../test/formal/README.md`](../test/formal/README.md#aggregate-backend-review).
