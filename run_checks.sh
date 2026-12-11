#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
mkdir -p artifacts

{
  echo "== compileall =="
  python3 -m compileall -q tls_alpn_backend_cutover_validator run_validator.py

  echo "== unit tests =="
  python3 -m unittest discover -s tests -p 'test_*.py' -v

  echo "== strict acceptance =="
  python3 run_validator.py acceptance \
    --output artifacts/tls-alpn-cutover-report.json \
    --result artifacts/result.json
} 2>&1 | tee artifacts/run-checks.log
