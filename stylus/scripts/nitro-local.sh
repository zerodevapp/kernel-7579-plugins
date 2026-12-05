#!/usr/bin/env bash
set -euo pipefail

name=${NITRO_CONTAINER:-sphincs-nitro}
port=${NITRO_PORT:-18547}
image=${NITRO_IMAGE:-offchainlabs/nitro-node@sha256:87548501c3ee41cff84e6764cc86f65eb7f0a14e2e50a0d3219d462e5793680d}
rpc="http://127.0.0.1:$port"
# The public development key 0x03 funds this address in the Nitro genesis.
dev_address=0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69

if ! docker container inspect "$name" >/dev/null 2>&1; then
    docker run --detach --name "$name" --publish "127.0.0.1:$port:8547" "$image" \
        --chain.id=412346 --init.dev-init --init.empty=false --init.dev-init-address="$dev_address" \
        --init.validate-genesis-assertion=false --node.dangerous.no-l1-listener \
        --node.parent-chain-reader.enable=false --node.dangerous.disable-blob-reader \
        --node.staker.enable=false --node.sequencer --execution.sequencer.enable \
        --node.dangerous.no-sequencer-coordinator --execution.stylus-target.allow-offchain-activation --http.addr=0.0.0.0 --http.port=8547 \
        '--http.vhosts=*' --http.api=eth,net,web3,arb >&2
else
    docker start "$name" >/dev/null
fi

for attempt in {1..120}; do
    if [[ $(cast chain-id --rpc-url "$rpc" 2>/dev/null || true) == 412346 ]]; then
        echo "$rpc"
        exit 0
    fi
    sleep 1
done
docker logs --tail 30 "$name" >&2
exit 1
