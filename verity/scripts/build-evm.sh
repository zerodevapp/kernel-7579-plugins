#!/usr/bin/env bash
# Verity -> Yul (lake exe ls-compile) -> EVM creation bytecode (solc --strict-assembly).
# Writes verity/artifacts/<Contract>.{yul,abi.json,storage.json,bin} and trust-report.json;
# the Foundry suite deploys the .bin files. Any ls-compile or solc diagnostic fails the build.
set -euo pipefail
cd "$(dirname "$0")/.."
SOLC=${SOLC:-solc}
out=artifacts

lake build ls-compile >/dev/null 2>&1 || { echo "lake build ls-compile failed" >&2; exit 1; }
mkdir -p "$out"
err=$(.lake/build/bin/ls-compile "$out" 2>&1 >/dev/null) || { echo "ls-compile failed: $err" >&2; exit 1; }
[ -z "$err" ] || { echo "ls-compile: $err" >&2; exit 1; }

for yul in "$out"/*.yul; do
  name=$(basename "$yul" .yul)
  log=$(mktemp)
  bin=$("$SOLC" --strict-assembly --evm-version prague --optimize --bin "$yul" 2>"$log") \
    || { echo "solc $yul failed:" >&2; cat "$log" >&2; exit 1; }
  [ ! -s "$log" ] || { echo "solc $yul:" >&2; cat "$log" >&2; exit 1; }
  rm -f "$log"
  printf '%s\n' "$bin" | awk '/Binary representation:/{getline; print; exit}' | tr -d '\n' > "$out/$name.bin"
  [ -s "$out/$name.bin" ] || { echo "no bytecode for $name" >&2; exit 1; }
done
