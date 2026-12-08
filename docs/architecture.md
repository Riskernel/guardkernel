# Architecture

`guardkernel` enforces a strict **Propose -> Check -> Act** separation across a 6-layer acyclic package graph verified by `tests/test_invariants.py`.

## Layered Dependency Graph

| Layer | Modules | Responsibility |
|---|---|---|
| **L0** | `models` | Pydantic v2 contracts (`ToolProposal`, `MandateContext`, `TelemetrySnapshot`, `GateDecision`, `AuditRecord`, `export_json_schemas`) |
| **L1** | `policy`, `approvals`, `compliance` | Bundled YAML Policy-as-Code, HMAC/Ed25519 M-of-N dual-control & AP2/TAP/SPT verification, OWASP/SOC2/PCI/EU AI Act registry |
| **L2** | `ledger`, `state_store`, `risk_provider`, `fraudkernel_bridge` | Authoritative WAL SQLite/InMemory ledgers, 9-scope sliding windows + Redis adapter, composite risk scoring, bidirectional `fraudkernel` bridge |
| **L3** | `validators/*` | 5 deterministic validators: schema integrity, MCP supply chain, telemetry grounding, policy consistency, blast radius |
| **L4** | `kernel`, `audit` | Atomic `FinancialRiskKernel`, SHA-256 hash-chained JSONL audit logger with secret redaction and bit-for-bit replay |
| **L5** | `simulation`, `adapters`, `redteam` | Shadow policy simulation/diff, MCP/LLM/framework/ASGI/Stripe adapters, GuardBench-50 & interactive HTML scorecard |
| **L6** | `cli`, `__init__` | Typer CLI (`guardkernel`) and top-level public API |

## Atomic Evaluation & TOCTOU Protection

`FinancialRiskKernel.evaluate()` wraps `build_snapshot -> validate -> commit` inside `with self.ledger.transaction(), self.state_store.transaction():`. On file-backed SQLite databases, both stores activate `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `busy_timeout = 5000`, and `BEGIN IMMEDIATE`, eliminating concurrent double-spend races. Callers can additionally pass `expected_state_version` to reject stale optimistic reads (`STATE_VERSION_CONFLICT_TOCTOU`).
