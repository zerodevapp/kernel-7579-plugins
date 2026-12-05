#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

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
revision=$(python3 -c 'import json; print(json.load(open("upstream.lock"))["aggregate_integration_reference"]["lean_vm_revision"])')
upstream leanVM https://github.com/leanEthereum/leanVM.git "$revision"
mkdir -p .local
staging=$(mktemp -d .local/stylus-verifier.XXXXXX)
trap 'rm -rf "$staging"' EXIT
git -C .upstream/leanVM archive "$revision" -- crates/verifier/src | tar -xf - -C "$staging" --strip-components 2
cp stylus/aggregate-verifier/upstream/Cargo.toml "$staging/"
patch -s -d "$staging" -p1 < stylus/aggregate-verifier/upstream/verifier.patch
if [[ -d .local/stylus-verifier ]]; then
    diff -qr "$staging" .local/stylus-verifier >&2 || {
        echo 'remove the generated .local/stylus-verifier directory and retry' >&2
        exit 1
    }
else
    mv "$staging" .local/stylus-verifier
fi
