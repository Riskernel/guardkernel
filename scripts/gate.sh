#!/usr/bin/env bash
# Local verification gate for guardkernel.
# Runs ruff check, ruff format --check, pyright, pytest (>=95% coverage floor),
# mkdocs build --strict, wheel smoke test, and gitleaks, ending with GATE: PASS or GATE: FAIL.
set -u
cd "$(dirname "$0")/.." || exit 1

export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

fail=0
step() {
  local name="$1"
  shift
  echo "=== $name"
  if "$@"; then
    echo "--- $name: PASS"
  else
    echo "--- $name: FAIL"
    fail=1
  fi
}

PYRIGHT_PYTHON="$(command -v "$PYTHON_BIN" || echo "$PYTHON_BIN")"

step ruff-check ruff check .
step ruff-format ruff format --check src/ tests/ examples/
step pyright pyright --pythonpath "$PYRIGHT_PYTHON"
step pytest-coverage "$PYTHON_BIN" -m pytest --cov=guardkernel --cov-report=term-missing --cov-fail-under=95
if command -v mkdocs >/dev/null 2>&1; then
  step mkdocs mkdocs build --strict -d /tmp/guardkernel-docs-site
  rm -rf /tmp/guardkernel-docs-site
else
  echo "--- mkdocs: FAIL (mkdocs binary not installed)"
  fail=1
fi
step wheel-smoke bash scripts/wheel_smoke.sh
if command -v gitleaks >/dev/null 2>&1; then
  if [ -d .git ]; then
    step gitleaks gitleaks detect --source . --no-banner
  else
    step gitleaks gitleaks detect --source . --no-git --no-banner
  fi
else
  echo "--- gitleaks: SKIP (binary not installed locally; enforced in CI)"
fi

if [ "$fail" -eq 0 ]; then
  echo "GATE: PASS"
else
  echo "GATE: FAIL"
fi
exit "$fail"
