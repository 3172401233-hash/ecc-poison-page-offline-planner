#!/usr/bin/env bash
# One-command verification for the ECC poison-page offline planner.
set -euo pipefail

cd "$(dirname "$0")"

echo "== [1/4] Syntax / bytecode compilation =="
python3 -m compileall -q ecc_poison_planner tests run_acceptance.py
echo "compileall OK"

echo "== [2/4] Unit and invariant tests (stdlib unittest; pytest-compatible) =="
python3 -m unittest discover -s tests -p 'test_*.py' -v

echo "== [3/4] Planner CLI example =="
python3 -m ecc_poison_planner plan examples/incident.json > artifacts/example-plan.json
python3 -c 'import json; p=json.load(open("artifacts/example-plan.json")); assert p["summary"]["critical_incidents"] == 1; assert len(p["actions"]) >= 10; print("plan CLI OK:", p["summary"])'

echo "== [4/4] End-to-end acceptance validator =="
mkdir -p artifacts
python3 run_acceptance.py --output artifacts/acceptance-report.json

echo ""
echo "All checks passed."
