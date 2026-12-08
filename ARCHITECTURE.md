# Architecture

`guardkernel` separates **Propose** (probabilistic LLM reasoning) from **Act** (irreversible financial side effects) using a synchronous, deterministic **Check** gate (`FinancialRiskKernel`).

## 1. Layered Dependency DAG

Import direction is strictly acyclic and verified in CI by `tests/test_invariants.py`:

```text
L0  models
      |
L1  policy, approvals, compliance
      |
L2  ledger, state_store, risk_provider, fraudkernel_bridge
      |
L3  validators (schema_integrity, telemetry_grounding, policy_consistency, blast_radius, mcp_security)
      |
L4  kernel, audit
      |
L5  simulation, adapters, redteam
      |
L6  cli, __init__
```

No lower layer imports a higher layer. Core runtime dependencies are strictly `pydantic`, `pyyaml`, `rich`, and `typer` plus the Python standard library.

## 2. Synchronous 5-Stage Evaluation Pipeline

Every call to `FinancialRiskKernel.evaluate(proposal)` executes atomically inside `with self.ledger.transaction(), self.state_store.transaction():` (SQLite `BEGIN IMMEDIATE` in WAL mode with automatic single-connection sharing when ledger and state store share a file path, or thread-safe `RLock` in memory), preventing concurrent TOCTOU double-spends:

1. **Ground-Truth Snapshot & FX Rate Resolution:** Fetches live `OrderRecord`, `AccountRecord`, and `PayeeRecord` directly from `LedgerBackend`, attaches monotonic `state_version` and exact `Decimal` FX multiplier `fx_rate_to_base`, and scores the proposal via `RiskSignalProvider`.
2. **Stage 1 (`schema_integrity` + `mcp_security`):** Enforces positive finite `Decimal`, ISO currency minor units (`JPY=0`, `USD/EUR/GBP=2`, `KWD/BHD=3`), raw float/currency confusion rejection, recursive nested forbidden-key scanning, `max_delegation_depth`, blocked PII/PAN field rules, fail-closed MCP tool-hash rug-pull pinning (`MCP_TOOL_HASH_MISSING` / `MCP_TOOL_RUG_PULL`), MCP description poisoning scanning, homoglyph shadowing detection, required entity IDs, and idempotency replay checks.
3. **Stage 2 (`telemetry_grounding`):** Verifies snapshot freshness, live balance drift, optimistic `expected_state_version` TOCTOU parity, tenant/user ownership isolation (`CROSS_TENANT_ACCESS`, `*_OWNER_MISMATCH`), frozen accounts, exact-`Decimal` FX conversion into `acct.currency` before balance/credit checks and ledger debits (`CURRENCY_CONVERSION_UNAVAILABLE` if unconvertible), OFAC/sanctioned payees, authoritative payee corridor matching, post-credit-escalation cooling locks, and deterministic `BOUNDED_REPAIR` clamping (for both refunds and credit-limit multipliers).
4. **Stage 3 (`policy_consistency`):** Evaluates tool allowlists, fail-closed RBAC role permissions (unlisted roles blocked when `tool_roles` is configured), required `VerificationLevel` gates, corridors on both proposal and authoritative ledger payee, fail-closed cryptographic AP2/Visa TAP/Stripe SPT mandates (`MandateVerifier` with `issued_at` window, `allowed_payees` over both `payee_id` and `destination_account`, and single-use `mandate.nonce` replay burn), Unicode/homoglyph/Base64-normalized injection patterns, and per-transaction caps in FX-normalized `base_currency` against the post-repair effective amount.
5. **Stage 4 (`blast_radius`):** Enforces exact-`Decimal` FX-normalized sliding windows across up to 9 scopes: `session`, `agent`, `user`, `new_payee`, `trace` (`parent_trace_id` multi-agent collusion), `payee_sink` (cross-user mule fan-in without double-counting repeat senders), `tenant`, `approval_holds` (ASI09 approval-fatigue escalation across both `session_id` and `agent_id`), and `global`. Non-cash tools (`adjust_credit_limit`, `reveal_personal_data`) enforce rate counts without consuming cash disbursement budgets.
6. **Stage 5 (`dual_control`):** When a `HOLD_FOR_APPROVAL` verdict receives an `approval_token`, verifies HMAC-SHA256 or Ed25519 signatures, M-of-N distinct approver quorum, exact `proposal_binding_hash`, `policy_hash`, TTL expiry, and single-use nonce replay burn before transitioning `HOLD_FOR_APPROVAL -> ALLOW`.

In `SHADOW` or `AUDIT_ONLY` enforcement mode, all 5 stages execute and log `would_action` and reason codes without blocking the caller.

## 3. Cryptographic Audit Trail & Bit-for-Bit Replay

`AuditLogger` appends SHA-256 hash-chained JSONL records (`prev_hash -> record_hash`):

- **Secret & PII Redaction:** Sensitive keys (`api_key`, `password`, `cvv`, `card_number`, `pin`, `secret`, `ssn`, etc.) in `raw_arguments` and `metadata` are recursively replaced with `"[REDACTED]"` before hashing.
- **O(1)-RAM Tail Recovery:** Re-opening an existing audit file seeks backward from EOF in 4 KB chunks rather than loading the entire history into memory.
- **Deterministic Replay:** Each record captures point-in-time `_replay_context` (snapshot + ledger ownership/version/corridor metadata + pinned hashes). `replay_audit_log()` verifies the SHA-256 chain first and then re-executes every record in an isolated kernel to prove bit-for-bit verdict parity.

## 4. Bidirectional `guardkernel <-> fraudkernel` Bridge Contract

`guardkernel` (runtime agentic firewall) and [`Riskernel/fraudkernel`](https://github.com/Riskernel/fraudkernel) (offline/streaming fraud ML lab and honest temporal evaluator) interoperate cleanly with zero hard cross-dependencies:

### A. `fraudkernel -> guardkernel` (Live ML Risk Signal Enrichment)

- **Canonical Event Projection (`proposal_to_fraudkernel_event`):**
  - Maps string IDs (`proposal_id`, `account_id`, `agent_id`, `session_id`, `payee_id`) to deterministic 52-bit positive integers (`1 <= id < 2**53`) via salted SHA-256 so `fraudkernel.schema.Event` `MAX_ID = 2**53` bounds always hold.
  - Maps tool names to canonical `fraudkernel` `EVENT_TYPES` and `RAIL_NAMES`:
    - `issue_refund` -> `event_type="refund"`, `rail="card_cnp"`
    - `create_payout` -> `event_type="payout"`, `rail="instant"`
    - `initiate_wire` -> `event_type="transfer"`, `rail="wire"`
    - `adjust_credit_limit` -> `event_type="credit_limit_change"`, `rail="card_cnp"`
    - `issue_credit` -> `event_type="promo_claim"`, `rail="wallet"`
- **In-Process Mode (`FraudKernelLocalProvider`):** Duck-types `FraudKernelRiskBridge.score(proposal, telemetry, policy)`, `DetectorScorer.score_event(event)`, `DecisionService.score(event)`, and plain callables. Normalizes score to exact `Decimal` in `[0.0000, 1.0000]` and maps `ReasonCode` items to `FK_REASON:<code>` signals.
- **HTTP Mode (`FraudKernelHTTPProvider`):**
  - Default `payload_mode="agent_risk"`: `POST /v1/agent-risk/score` with `{"proposal": <ToolProposal JSON>, "telemetry": <TelemetrySnapshot JSON>}` and `X-API-Key` / `Authorization: Bearer` headers. Expects `{"risk_score": ..., "signals": [...], "reason_codes": [...], "model_version": ..., "metadata": {...}}` and propagates `signals`, `reason_codes`, and `reasons`.
  - Event mode `payload_mode="event"`: `POST /v1/score` with `fraudkernel.schema.Event` JSON. Expects `{"score": ..., "reasons": [...], "model_version": ...}`.
  - Protected by a built-in circuit breaker (`circuit_breaker_threshold`, `circuit_breaker_cooldown_seconds`) falling back deterministically to `LocalHeuristicRiskProvider`.
- **Composition (`CompositeRiskProvider`):** Combines `LocalHeuristicRiskProvider`, `FraudKernelLocalProvider` / `FraudKernelHTTPProvider`, and `RiskernelEnterpriseClient` using exact `Decimal` `max`, `mean`, or `weighted` aggregation.

### B. `guardkernel -> fraudkernel` (Offline Calibration & Audit Evaluation)

- `guardkernel demo` embeds ground-truth `is_fraud` (`0`/`1`) and `scenario_id` in `proposal.metadata`, so `audit_trace.jsonl` ingests directly into `fraudkernel audit audit_trace.jsonl`.
- `export_audit_for_fraudkernel(audit_path, out_path)` (and `guardkernel export-fraudkernel`) converts any `guardkernel` SHA-256 `audit_trace.jsonl` into canonical tabular JSONL, CSV, or Parquet with columns `event_id`, `event_time`, `amount`, `score`, `is_fraud`, `action`, `scenario_id`, `currency`, `rail`, `tool_name`, `account_id`, `user_id`, `tenant_id`, `policy_name`, `reason_codes`, and `owasp_categories` ready for direct ingestion by `fraudkernel audit`.
