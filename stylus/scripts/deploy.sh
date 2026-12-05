#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ $# != 1 ]]; then
    echo 'usage: stylus/scripts/deploy.sh direct-verifier|aggregate-verifier' >&2
    exit 2
fi
case "$1" in direct-verifier|aggregate-verifier) ;; *) exit 2 ;; esac
rpc=${NITRO_RPC_URL:-http://127.0.0.1:18547}
if [[ "$rpc" != http://127.0.0.1:* || $(cast chain-id --rpc-url "$rpc") != 412346 ]]; then
    echo 'this deployment script requires the local Nitro development chain (412346)' >&2
    exit 2
fi
# Public development key funded by scripts/stylus/nitro-local.sh.
key=0000000000000000000000000000000000000000000000000000000000000003
wasm=$(stylus/scripts/build-wasm.sh "$1")
# Deploy only the Wasm whose hash is recorded.
built=$(shasum -a 256 "$wasm" | cut -d ' ' -f 1)
expected=$(awk -v name="$1" '$2 == name {print $1}' stylus/wasm.sha256)
if [[ "$built" != "$expected" ]]; then
    echo "$1 built to $built, stylus/wasm.sha256 has $expected" >&2
    exit 1
fi
cd "stylus/$1"
output=$(cargo stylus deploy --no-verify --endpoint "$rpc" --private-key "$key" \
    --wasm-file "$wasm" 2>&1) || {
    echo "$output" >&2
    exit 1
}
echo "$output" >&2
echo "$output" | sed -En 's/.*deployed code at address: .*(0x[0-9a-f]{40}).*/\1/p'
