#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

rpc=${NITRO_RPC_URL:-http://127.0.0.1:18549}
if [[ "$rpc" != http://127.0.0.1:* || $(cast chain-id --rpc-url "$rpc") != 412346 ]]; then
    echo 'this setup requires a local Nitro development chain (412346)' >&2
    exit 2
fi

# Match the pinned Stylus SDK devnet bootstrap.
key=0x0000000000000000000000000000000000000000000000000000000000000003
# A checkout of a pinned upstream at .upstream/<name>, fetched on first use.
upstream() {
    local name=$1 url=$2 revision=$3 path=.upstream/$1
    if [[ ! -e "$path/.git" ]]; then
        git init -q "$path"
        git -C "$path" fetch --quiet --depth 1 "$url" "$revision"
        git -C "$path" checkout --quiet --detach FETCH_HEAD
    fi
    test "$(git -C "$path" rev-parse HEAD)" = "$revision"
    git -C "$path" diff --quiet HEAD --
}
# The revision the crates' Cargo.toml pins.
upstream stylus-sdk https://github.com/OffchainLabs/stylus-sdk-rs.git 76f8b055ec0bf421edd542b164dc2917c9e4e0bd
source_file=.upstream/stylus-sdk/stylus-tools/src/devnet/bytecode.rs
factory=0x4e59b44847b379578588920ca78fbf26c0b4956c
deployer=0xcEcba2F1DC234f70Dd89F2041029807F8D03A990
send() { cast send --rpc-url "$rpc" --private-key "$key" --json "$@" | jq -e 'select(.status == "0x1") | .transactionHash' >&2; }
constant() {
    python3 - "$source_file" "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
section = text.split("const " + sys.argv[2] + ":")[1].split(");")[0]
print("".join(re.findall(r'"([0-9a-f]+)"', section)))
PY
}

# Zero the synthetic parent-chain price for execution-only experiments.
arb_owner=0x0000000000000000000000000000000000000070
send "$arb_owner" 'setL1PricePerUnit(uint256)' 0
# This named devnet's genesis is ArbOS 59. Fragmented Stylus deployment requires 61.
if [[ $(cast call --rpc-url "$rpc" 0x0000000000000000000000000000000000000064 'arbOSVersion()(uint256)') -lt 116 ]]; then
    send "$arb_owner" 'scheduleArbOSUpgrade(uint64,uint64)' 61 0
    send 0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69
fi
if [[ $(cast code --rpc-url "$rpc" "$factory") == 0x ]]; then
    send 0x3fab184622dc19b6109349b94811493bf2a45362 --value 0.1ether
    cast publish --rpc-url "$rpc" "0x$(constant CREATE2_FACTORY_RAW_TX)" >&2
    [[ $(cast code --rpc-url "$rpc" "$factory") != 0x ]]
fi
if [[ $(cast code --rpc-url "$rpc" "$deployer") == 0x ]]; then
    send "$factory" --data "0x$(printf '%064d' 0)$(constant STYLUS_DEPLOYER)"
    [[ $(cast code --rpc-url "$rpc" "$deployer") != 0x ]]
fi
