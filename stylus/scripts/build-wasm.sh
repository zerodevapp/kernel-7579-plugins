#!/usr/bin/env bash
# Build one verifier to Wasm and print the file's path.
#
# A plain build's bytes depend on where it runs: rustc writes source paths into panic
# messages, and Cargo derives symbol names from the path of a path dependency, which the
# aggregate verifier has. So this copies the sources to one fixed directory, builds there,
# and maps that directory and Cargo's home to fixed names. stylus/wasm.sha256 holds the
# hashes this gives. The fixed directory is under /tmp, whose real path differs between
# macOS and Linux, so the hashes are for the system named in that file.
set -euo pipefail
cd "$(dirname "$0")/../.."

case "${1:-}" in
    direct-verifier) wasm=lean_sphincs_verifier_stylus ;;
    aggregate-verifier)
        stylus/scripts/prepare-verifier.sh
        wasm=lean_sphincs_aggregate_verifier_stylus
        ;;
    *) echo 'usage: stylus/scripts/build-wasm.sh direct-verifier|aggregate-verifier' >&2; exit 2 ;;
esac

root=$PWD
stage=$(cd /tmp && pwd -P)/lean-sphincs-stylus-build
rm -rf "$stage"
mkdir -p "$stage/stylus" "$stage/.local"
tar -C "$root/stylus" --exclude target -cf - "$1" | tar -C "$stage/stylus" -xf -
if [[ -d .local/stylus-verifier ]]; then cp -R .local/stylus-verifier "$stage/.local/"; fi

home=${CARGO_HOME:-$HOME/.cargo}
# The crate's own flags (.cargo/config.toml), which this variable replaces, and the two maps.
flags=(-C target-cpu=mvp -C target-feature=+bulk-memory
    "--remap-path-prefix=$stage=/lean-sphincs" "--remap-path-prefix=$home=/cargo")
encoded=$(printf '%s\x1f' "${flags[@]}")
target=$root/stylus/$1/target/reproducible
(cd "$stage/stylus/$1" && CARGO_ENCODED_RUSTFLAGS=${encoded%$'\x1f'} CARGO_TARGET_DIR=$target \
    cargo build --locked --release --target wasm32-unknown-unknown >&2)
rm -rf "$stage"
echo "$target/wasm32-unknown-unknown/release/$wasm.wasm"
