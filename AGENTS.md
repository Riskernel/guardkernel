# AGENTS.md

Instructions for coding agents and contributors working in `Riskernel/guardkernel`. For deeper design details see [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,docs,crypto]"
```

Python 3.11 or newer. Core runtime dependencies are strictly minimal (`pydantic`, `pyyaml`, `rich`, `typer` plus Python stdlib). Everything else (`crypto`, `redis`, `fraudkernel`, `mcp`, `fastapi`) stays an optional extra so core evaluation remains sub-millisecond and dependency-light.

## Commands

```bash
guardkernel --version
guardkernel demo                              # Run GuardBench-50, write audit + interactive HTML scorecard
guardkernel redteam --suite full-50           # Strict exit-code red-team suite (or --suite v1-20)
guardkernel audit-verify audit_trace.jsonl    # Verify SHA-256 hash chain
guardkernel replay audit_trace.jsonl          # Verify bit-for-bit deterministic replay
guardkernel simulate audit_trace.jsonl --policy strict.yaml
guardkernel diff-policy default.yaml strict.yaml
guardkernel compliance-export audit_trace.jsonl --out-dir compliance
guardkernel export-fraudkernel audit_trace.jsonl --out fk_events.jsonl
guardkernel init-policy --out policy.yaml --template default|strict|trading
guardkernel schemas --out-dir schemas/
guardkernel mcp-proxy --policy policy.yaml -- <upstream-mcp-command>
```

## Verification Gate (Run Before Claiming Any Change Done)

```bash
bash scripts/gate.sh
```

`scripts/gate.sh` runs:
1. `ruff check .`
2. `ruff format --check src/ tests/ examples/`
3. `pyright`
4. `pytest --cov=guardkernel --cov-fail-under=95`
5. `mkdocs build --strict`
6. `bash scripts/wheel_smoke.sh` (builds wheel, installs in an isolated external venv, runs CLI with bundled policies)
7. `gitleaks detect` (when installed; always enforced in CI)

## Architectural Invariants (Enforced by `tests/test_invariants.py`)

- **Exact `Decimal` monetary arithmetic:** Never use binary `float` for monetary amounts, caps, FX conversions, or sliding-window sums.
- **Zero unsafe serialization or dynamic code execution:** Never import `pickle`, `dill`, `cloudpickle`, `joblib`, `shelve`, or `marshal`; never call `eval()`, `exec()`, or unsafe `yaml.load()`.
- **Strict layered import DAG:** Lower layers never import higher layers:
  - L0: `models`
  - L1: `policy`, `approvals`, `compliance`
  - L2: `ledger`, `state_store`, `risk_provider`, `fraudkernel_bridge`
  - L3: `validators`
  - L4: `kernel`, `audit`
  - L5: `simulation`, `adapters`, `redteam`
  - L6: `cli`, `__init__`
- **Bundled policies stay wheel-safe:** Always edit bundled YAML templates in `src/guardkernel/policies/` and keep top-level `policies/` in sync. Load defaults via `importlib.resources`, never via repo-relative paths.
- **No fabricated idempotency keys:** Adapters default to `strict` mode (passing `None` when omitted so the kernel fails closed) or explicit `deterministic_hash`. Never silently invent random `uuid4()` keys.
- **Honest measured numbers only:** Every benchmark loss, latency, and record count in README or docs must come from an actual run of `guardkernel`.
- **Clean-room Apache-2.0 only:** Do not copy GPL or unlicensed third-party code. Do not edit `LICENSE` or `NOTICE`.
