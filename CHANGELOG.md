# Changelog

All notable changes to `guardkernel` are documented in this file.

## [0.2.0] - 2026-12-08

### Added
- **GuardBench-50 (`S01`-`S50`):** Expanded from 20 to 50 deterministic scenarios (42 adversarial exploits + 8 benign controls) with 100% coverage of OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`) and Riskernel ScamScript-Bench social engineering & memo-injection attacks (`$67,194.00` unprotected loss -> `$0.00` protected loss, `0` false positives, `92/92` bit-for-bit replayed records).
- **Cryptographic Dual-Control & Agentic Mandates (`approvals.py`):** HMAC-SHA256 (zero-dep stdlib) and optional Ed25519 M-of-N distinct-approver single-use tokens (`ApprovalTokenIssuer`, `ApprovalTokenVerifier`) for `HOLD_FOR_APPROVAL -> ALLOW` resume, plus `MandateVerifier` and `sign_mandate` for Google AP2 Intent/Cart, Visa TAP, Mastercard Agent Pay, and Stripe SPT envelopes.
- **MCP Supply-Chain Security & Proxy (`validators/mcp_security.py`, `adapters/mcp_proxy.py`):** `tools/list` SHA-256 manifest hash pinning (anti-rug-pull), tool-description poisoning scanning, Cyrillic/Unicode homoglyph shadowing detection, `tool_result` indirect-injection sanitization, and drop-in `MCPStdioGuardProxy` / `MCPHTTPGuardMiddleware` (`guardkernel mcp-proxy`).
- **Bidirectional `fraudkernel` Bridge (`fraudkernel_bridge.py`):** `FraudKernelLocalProvider`, `FraudKernelHTTPProvider` (with circuit breaker & fallback), `CompositeRiskProvider`, canonical `proposal_to_fraudkernel_event()`, and `export_audit_for_fraudkernel()` (`guardkernel export-fraudkernel`).
- **9-Scope FX-Normalized Blast Radius & WAL Transactions:** Added `trace` (`parent_trace_id` collusion), `payee_sink` (cross-user mule fan-in), `tenant`, and `approval_holds` (ASI09 fatigue flood) scopes; `RedisStateStoreAdapter`; SQLite WAL + `BEGIN IMMEDIATE` atomic transactions; optimistic `state_version` TOCTOU verification; exact `Decimal` FX conversion and ISO currency minor-unit precision (`JPY=0`, `USD/EUR/GBP=2`, `KWD/BHD=3`).
- **Shadow Mode, Simulation, Policy Diff & Compliance Export (`simulation.py`, `compliance.py`):** `EnforcementMode` (`ENFORCE | SHADOW | AUDIT_ONLY`), `simulate_policy_on_audit_log`, `diff_policies`, and `export_compliance_bundle` mapping 70+ reason codes to OWASP ASI01-ASI10, SOC 2, PCI-DSS v4.0, EU AI Act, Fed SR 11-7/26-2, Reg E, UK PSR, and PSD3.
- **Interactive Zero-CDN Forensic Scorecard (`html_report.py`):** OWASP `ASI01`-`ASI10` clickable heatmap, action/kind filters, search bar, and expandable 4-stage + compliance forensic drawers.
- **Production Framework & Payment Adapters:** Async/sync `@guard_financial_tool`, `LangChainToolGuard`, `LangGraphGuardNode`, `wrap_pydantic_ai_tool`, `CrewAIGuardHook`, `FastAPIFinancialGuardMiddleware`, and `StripeFinancialGuard`.
- **Packaging, Gate & Supply-Chain Hardening:** PEP 561 `py.typed`, wheel-bundled YAML policies via `importlib.resources` (`default`, `strict`, `trading`), `scripts/gate.sh`, `scripts/wheel_smoke.sh`, `tests/test_invariants.py`, `mkdocs` site, `CITATION.cff`, `llms.txt`, and SHA-pinned GitHub Actions including PyPI Trusted Publisher `release.yml`.

### Fixed
- Bundled YAML policies inside `src/guardkernel/policies/` so installed PyPI wheels never fail with `FileNotFoundError`.
- Removed random `uuid4()` idempotency-key fabrication in adapters (defaulting to fail-closed `strict` mode or opt-in `deterministic_hash`).
- Hardened RBAC (`UNAUTHORIZED_TOOL_FOR_ROLE` fail-closed on unlisted roles), `MandateVerifier` (mandatory key requirement, Ed25519 signing order, `allowed_payees` over both `payee_id` and `destination_account`, `issued_at` window, single-use `mandate.nonce` replay protection), MCP pinning (`MCP_TOOL_HASH_MISSING` on pinned tools omitting hash, notification-shaped `tools/call` gating, blocked-tool persistence), cross-currency FX balance/credit-limit conversion into `acct.currency`, Redis ZSET unique event IDs with retention pruning, opt-in ASGI identity headers (`trust_identity_headers=False` default), Stripe reserved-parameter protection, and shared-file SQLite single-connection atomic transactions.
- Enforced cross-tenant and owner isolation (`CROSS_TENANT_ACCESS`, `*_OWNER_MISMATCH`), authoritative ledger `PayeeRecord.corridor` & sanctions validation, recursive nested forbidden-key inspection, working `clamp_credit_limit_to_max` `BOUNDED_REPAIR` with post-clamp cap re-evaluation, non-cash velocity volume isolation, O(1)-RAM EOF audit tail recovery, secret/PII audit redaction, and canonical `is_fraud` export for direct `fraudkernel audit` ingestion.
- Fixed CLI `init-policy` to support both positional path and `--out`/`-o`, dynamic `__version__` display, and `replay`/`simulate --mandate-secret`.

## [0.1.0] - 2026-12-01

- Initial open-core release with 4 deterministic validators, 5 sliding-window scopes, 20-scenario benchmark, SHA-256 hash-chained audit logging with replay, and starter Python/MCP/OpenAI/Anthropic wrappers.
