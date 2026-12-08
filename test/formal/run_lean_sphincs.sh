#!/usr/bin/env bash
set -euo pipefail

results=${1:?Pass a directory for verification results}
python=${PYTHON:-python3}
mkdir -p "$results"

{
    git rev-parse HEAD
    forge --version
    halmos --version
    "$python" -c 'import platform, z3; print(platform.python_version()); print(z3.get_full_version())'
} | tee "$results/versions.txt"

forge build 2>&1 | tee "$results/build.log"
forge test --summary 2>&1 | tee "$results/foundry.log"
halmos --match-contract '^LeanSphincs.*Halmos$' --loop 4 --no-status \
    --solver-timeout-assertion 60s --json-output "$results/halmos.json" 2>&1 | tee "$results/halmos.log"

"$python" - "$results/halmos.json" <<'PY'
import json
from pathlib import Path
import sys

report = json.loads(Path(sys.argv[1]).read_text())
tests = [test for contract in report["test_results"].values() for test in contract]
if report["exitcode"] or not tests:
    raise SystemExit("Halmos must execute at least one passing check")
for test in tests:
    _, completed, blocked = test["num_paths"]
    if test["exitcode"] or test["num_bounded_loops"] or not completed or blocked:
        raise SystemExit(f"Halmos failed or stopped exploring paths for {test['name']}")
print(f"Checked {len(tests)} Halmos results for failures, truncated loops, and blocked paths.")
PY

PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_arithmetic.py | tee "$results/arithmetic.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_equivalence.py | tee "$results/equivalence.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_bytecode.py | tee "$results/bytecode.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_wrapper.py | tee "$results/wrapper.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_heap.py | tee "$results/heap.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_duplicates.py | tee "$results/duplicates.log"
# The Yul check of the Verity verifier parses with the compiler Foundry installed.
export SOLC=${SOLC:-$(command -v solc || find "$HOME" -type f -name 'solc-0.8.30' 2>/dev/null | head -n 1)}
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_verity_yul.py | tee "$results/verity-yul.log"
# The EVM interpreter run as a plain EVM. The mutant suites of this script take about an hour and run on demand.
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_proof_engine.py interpreter | tee "$results/proof-engine.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_unrolled_yul.py | tee "$results/unrolled-yul.log"
PYTHONDONTWRITEBYTECODE=1 "$python" test/formal/lean_sphincs_unrolled_bytecode.py | tee "$results/unrolled-bytecode.log"
# The unrolled verifier is generated: the committed file must be what the generator writes.
diff <("$python" test/formal/generate_lean_sphincs_unrolled.py) src/utils/LeanSphincsVerifierUnrolled.sol
