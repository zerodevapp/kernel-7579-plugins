# Stylus WASM Verifier for Finalized Ethereum `lean-sphincs`

Zero-dependency, zero-allocation `no_std` Rust Arbitrum Stylus verifier matching Ethereum's finalized leanSPHINCS specification (`ethereum/lean-sphincs@164608f`: `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`, 36-byte public key, 5,646-byte signature).

Natively implements **both** interfaces in a single 3.9 KB (Brotli-compressed) WASM contract:
- `ILeanSphincs.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) -> bool` (`0xf2fd7e98`)
- `IERC7913SignatureVerifier.verify(bytes calldata key, bytes32 hash, bytes calldata sig) -> bytes4` (`0x024ad318`)

## Keccak Backend Findings (Arbitrum Nitro `v3.12.2`)

- **Default (`vm_hooks::native_keccak256` hostio)**: **39,729 gas** bare execution (**3.9 KB** compressed WASM) — only **4,065 gas** above the 35,664 gas Keccak floor (**2.06× cheaper** than upstream EVM `LeanSphincs.sol` at 81,967 gas, and **1.82× cheaper** than hand-rolled EVM at 72,488 gas).
- **Comparison (`--features wasm-keccak`)**: **104,968 gas** bare execution (**6.1 KB** compressed WASM) — pure in-WASM `keccak_f1600` is 2.64× more expensive than Nitro's `native_keccak256` hostio on Arbitrum Stylus.

## Commands

```bash
# Native unit tests against upstream python_key0_0 & KAT fixtures
cargo test --manifest-path stylus/direct-verifier/Cargo.toml

# Reproducible WASM build (matches stylus/wasm.sha256)
stylus/scripts/build-wasm.sh direct-verifier

# Start local Arbitrum Nitro v3.12.2 dev node and deploy + activate
stylus/scripts/nitro-local.sh
stylus/scripts/deploy.sh direct-verifier
```
