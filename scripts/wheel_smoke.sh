#!/usr/bin/env bash
# Build wheel into a clean temporary directory, install into an isolated venv OUTSIDE the repo,
# and verify bundled policies + CLI commands work with zero repo-root fallback.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "[wheel_smoke] Building wheel from $REPO_ROOT into $WORK/dist ..."
"$PYTHON_BIN" -m build --wheel --outdir "$WORK/dist" "$REPO_ROOT"

if command -v twine >/dev/null 2>&1; then
  echo "[wheel_smoke] Running twine check ..."
  twine check "$WORK"/dist/*.whl
fi

echo "[wheel_smoke] Installing wheel into clean external venv ..."
"$PYTHON_BIN" -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install --quiet --upgrade pip
"$WORK/venv/bin/pip" install --quiet "$WORK"/dist/*.whl

mkdir -p "$WORK/run"
cd "$WORK/run"

echo "[wheel_smoke] Verifying CLI from outside repository root ..."
"$WORK/venv/bin/guardkernel" --version
"$WORK/venv/bin/guardkernel" init-policy --out policy.yaml --template default
"$WORK/venv/bin/guardkernel" init-policy --out strict.yaml --template strict
"$WORK/venv/bin/guardkernel" init-policy --out trading.yaml --template trading
"$WORK/venv/bin/guardkernel" diff-policy policy.yaml strict.yaml
"$WORK/venv/bin/guardkernel" demo --suite full-50 --audit-out audit.jsonl --html-out scorecard.html --compliance-dir compliance
"$WORK/venv/bin/guardkernel" audit-verify audit.jsonl
"$WORK/venv/bin/guardkernel" replay audit.jsonl
"$WORK/venv/bin/guardkernel" simulate audit.jsonl --policy strict.yaml
"$WORK/venv/bin/guardkernel" export-fraudkernel audit.jsonl --out fk.jsonl
"$WORK/venv/bin/guardkernel" schemas --out-dir schemas
"$WORK/venv/bin/guardkernel" redteam --suite full-50
"$WORK/venv/bin/guardkernel" redteam --suite v1-20

echo "[wheel_smoke] PASS"
