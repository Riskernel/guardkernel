# Contributing to guardkernel

Contributions are welcome under the Apache License 2.0.

## Development Workflow

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,docs,crypto]"
bash scripts/gate.sh
```

## Expectations for Pull Requests

1. **Deterministic & Exact:** All monetary math must use exact `Decimal` arithmetic. No random state or wall-clock flake in tests.
2. **Respect Architecture & Invariants:** `tests/test_invariants.py` enforces zero unsafe serialization (`pickle`, `eval`, `exec`, `yaml.load`) and strict L0-L6 import layering.
3. **Keep Core Lean:** Core runtime dependencies stay limited to `pydantic`, `pyyaml`, `rich`, `typer`, and stdlib. Optional integrations belong under `[project.optional-dependencies]`.
4. **Tests & Coverage:** Add unit tests for every new validator, adapter, or scenario. Coverage must remain >= 95% with 0 `ruff` and 0 `pyright` errors.
5. **Defensive Framing:** All red-team scenarios in `GuardBench` exist strictly to benchmark and harden defensive controls on synthetic fixtures.
6. **Sign-off:** Sign commits with `git commit -s` (Developer Certificate of Origin).
