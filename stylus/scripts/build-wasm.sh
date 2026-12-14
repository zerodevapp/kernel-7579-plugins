#!/usr/bin/env bash
# Reproducible WASM build for the finalized leanSPHINCS Stylus direct verifier.
set -euo pipefail
cd "$(dirname "$0")/../.."

variant=${1:-direct-verifier}
extra_args=()
suffix=""
case "$variant" in
    direct-verifier) ;;
    direct-verifier-wasm-keccak)
        extra_args=(--features wasm-keccak)
        suffix="-wasm-keccak"
        ;;
    *)
        echo 'usage: stylus/scripts/build-wasm.sh [direct-verifier|direct-verifier-wasm-keccak]' >&2
        exit 2
        ;;
esac

root=$PWD
stage=$(cd /tmp && pwd -P)/lean-sphincs-stylus-build
rm -rf "$stage"
mkdir -p "$stage/stylus"
tar -C "$root/stylus" --exclude target -cf - direct-verifier | tar -C "$stage/stylus" -xf -

home=${CARGO_HOME:-$HOME/.cargo}
flags=(-C target-cpu=mvp -C target-feature=+bulk-memory
    "--remap-path-prefix=$stage=/lean-sphincs" "--remap-path-prefix=$home=/cargo")
encoded=$(printf '%s\x1f' "${flags[@]}")
target="$root/stylus/direct-verifier/target/reproducible${suffix}"
(cd "$stage/stylus/direct-verifier" && CARGO_ENCODED_RUSTFLAGS=${encoded%$'\x1f'} CARGO_TARGET_DIR="$target" \
    cargo build --release --target wasm32-unknown-unknown "${extra_args[@]}" >&2)
rm -rf "$stage"
echo "$target/wasm32-unknown-unknown/release/lean_sphincs_verifier_stylus.wasm"
