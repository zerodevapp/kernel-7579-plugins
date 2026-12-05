#!/usr/bin/env bash
# Every check this directory promises. Silent and exit 0 when all pass.
#   lake build   the contract, the specification and the proofs; no `sorry`
#   axioms       scripts/Axioms.lean: Lean's three standard axioms only
#   spec-check   the verifier specification and model on the 41 natively judged cases
#   build-evm    Verity -> Yul -> bytecode, and the committed artifacts are up to date
#   forge        the suite against the solc build and the Verity build, and their differential
set -uo pipefail
cd "$(dirname "$0")/.."
log=$(mktemp)
fail() { echo "FAIL $1"; tail -n 20 "$log"; exit 1; }

lake build LeanSphincs ls-compile verifier-spec-check >"$log" 2>&1 || fail "lake build"
grep -q "declaration uses .sorry." "$log" && fail "sorry"

lake env lean scripts/Axioms.lean >"$log" 2>&1 || fail "axioms (error)"
tr -d '\n' <"$log" | sed 's/depends on axioms: \[propext, *Classical.choice, *Quot.sound\]//g' \
  | grep -q "axioms" && fail "axioms (non-standard)"

# the verifier specification and model against the native verdicts
.lake/build/bin/verifier-spec-check ../test/fixtures >"$log" 2>&1 || fail "verifier-spec-check"

before=$(cat artifacts/*.bin 2>/dev/null | shasum -a 256)
scripts/build-evm.sh >"$log" 2>&1 || fail "build-evm"
[ "$before" = "$(cat artifacts/*.bin | shasum -a 256)" ] || { echo "FAIL artifacts were stale (now rebuilt)"; exit 1; }

(cd .. && forge test --match-path 'test/verity/*') >"$log" 2>&1 || fail "forge"
rm -f "$log"
