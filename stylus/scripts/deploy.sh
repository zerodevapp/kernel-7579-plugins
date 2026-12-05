#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ $# != 1 ]]; then
    echo 'usage: stylus/scripts/deploy.sh direct-verifier|aggregate-verifier' >&2
    exit 2
fi
case "$1" in
    direct-verifier) wasm=lean_sphincs_verifier_stylus ;;
    aggregate-verifier)
        stylus/scripts/prepare-verifier.sh
        wasm=lean_sphincs_aggregate_verifier_stylus
        ;;
    *) exit 2 ;;
esac
rpc=${NITRO_RPC_URL:-http://127.0.0.1:18547}
if [[ "$rpc" != http://127.0.0.1:* || $(cast chain-id --rpc-url "$rpc") != 412346 ]]; then
    echo 'this deployment script requires the local Nitro development chain (412346)' >&2
    exit 2
fi
# Public development key funded by scripts/stylus/nitro-local.sh.
key=0000000000000000000000000000000000000000000000000000000000000003
cd "stylus/$1"
cargo build --locked --release --target wasm32-unknown-unknown >&2
output=$(cargo stylus deploy --no-verify --endpoint "$rpc" --private-key "$key" \
    --wasm-file "target/wasm32-unknown-unknown/release/$wasm.wasm" 2>&1) || {
    echo "$output" >&2
    exit 1
}
echo "$output" >&2
echo "$output" | sed -En 's/.*deployed code at address: .*(0x[0-9a-f]{40}).*/\1/p'
