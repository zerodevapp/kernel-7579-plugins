#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

variant=${1:-direct-verifier}
rpc=${NITRO_RPC_URL:-http://127.0.0.1:18547}
if [[ "$rpc" != http://127.0.0.1:* || $(cast chain-id --rpc-url "$rpc") != 412346 ]]; then
    echo 'this deployment script requires the local Nitro development chain (412346)' >&2
    exit 2
fi
key=0000000000000000000000000000000000000000000000000000000000000003
wasm=$(stylus/scripts/build-wasm.sh "$variant")
if [[ -f stylus/wasm.sha256 && "$variant" == "direct-verifier" ]]; then
    built=$(shasum -a 256 "$wasm" | cut -d ' ' -f 1)
    expected=$(awk -v name="$variant" '$2 == name {print $1}' stylus/wasm.sha256)
    if [[ -n "$expected" && "$built" != "$expected" ]]; then
        echo "$variant built to $built, stylus/wasm.sha256 has $expected" >&2
        exit 1
    fi
fi
cd stylus/direct-verifier
output=$(cargo stylus deploy --no-verify --endpoint "$rpc" --private-key "$key" --wasm-file "$wasm" 2>&1) || {
    echo "$output" >&2
    exit 1
}
echo "$output" >&2
echo "$output" | sed -En 's/.*deployed code at address: .*(0x[0-9a-f]{40}).*/\1/p'
