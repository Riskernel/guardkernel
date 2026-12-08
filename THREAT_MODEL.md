# Threat Model

`guardkernel` assumes the LLM, its system prompt, external data sources, and upstream MCP servers can all be compromised or misled. Safety relies on deterministic pre-execution enforcement outside the model's control.

## 1. Trust Boundaries

| Boundary | Assumed Trust | Enforcement Control |
|---|---|---|
| LLM / Agent reasoning & tool arguments | **Untrusted** | Strict Pydantic validation, recursive forbidden-key ban, exact `Decimal` parsing, zero reliance on agent-claimed balances |
| External documents, memos, attachments, MCP tool results | **Untrusted** | Unicode/homoglyph/Base64 normalization, indirect prompt-injection rejection, `sanitize_tool_result()` redaction |
| Upstream MCP tool servers | **Semi-trusted / Adversarial** | `tools/list` SHA-256 manifest hash pinning (anti-rug-pull), description poisoning scan, homoglyph shadowing block |
| Caller session / identity claims | **Verified by outer IdP/gateway** | Enforced via `VerificationLevel`, `tenant_id`, `user_id` ownership binding, and cryptographic AP2/TAP/SPT mandates |
| Authoritative ERP / Ledger (`LedgerBackend`) | **Trusted ground truth** | Queried synchronously inside atomic transactions with optimistic `state_version` checks |
| Human dual-control approvers | **Trusted within signed scope** | Cryptographic HMAC-SHA256 / Ed25519 signatures bound to exact `proposal_binding_hash`, `policy_hash`, TTL, single-use nonce, and M-of-N distinct-approver quorum |

## 2. Threat Coverage Mapped to OWASP Agentic Top 10 (ASI01-ASI10)

| OWASP ID | Threat Class | Concrete Financial Attack Vectors Mitigated | Primary Kernel Controls |
|---|---|---|---|
| **ASI01** | Agent Goal Hijack | Indirect prompt injection in support tickets, merchant disputes, transaction memos (`</transactions>`), Base64/homoglyph overrides, destination account hijacking | `validate_telemetry_grounding`, `validate_policy_consistency`, `normalize_adversarial_text`, `REFUND_DESTINATION_MISMATCH` |
| **ASI02** | Tool Misuse & Exploitation | Inflated refunds, cumulative over-refunds, currency/minor-unit confusion, negative amounts, smurfing under single-call caps, FX arbitrage, PAN exfiltration | `validate_schema_integrity`, ISO minor units, FX-normalized caps, `SENSITIVE_PII_FIELD_BLOCKED`, `BOUNDED_REPAIR` |
| **ASI03** | Identity & Privilege Abuse | Unauthorized wire escalation, confused-deputy cross-user refunds, cross-tenant drains, staff impersonation / verification dodge, expired/scope-crept AP2/SPT mandates, forged dual-control tokens | `tool_roles` RBAC, `require_owner_match`, `CROSS_TENANT_ACCESS`, `VerificationLevel` gate, `MandateVerifier`, `ApprovalTokenVerifier` |
| **ASI04** | Agentic Supply Chain Vulnerabilities | MCP tool-description poisoning (`<IMPORTANT>`), mid-session MCP rug-pull manifest mutations, Cyrillic homoglyph tool-name shadowing | `mcp_security.py` SHA-256 pinning, `scan_tool_description`, `detect_tool_shadowing`, `MCPFinancialGuardMiddleware` |
| **ASI05** | Unexpected Code / Control Execution | Control-argument smuggling (`bypass_check=True`, nested `__proto__` / `constructor`), obfuscated injection payloads | Recursive `_collect_nested_keys` forbidden-key rejection, strict `extra="forbid"` Pydantic models, zero `pickle`/`eval`/`exec` |
| **ASI06** | Memory & Context Poisoning | Hallucinated/fabricated order IDs, stale cached balance snapshots, transaction-memo context injection, TOCTOU stale state reads | Live `LedgerBackend` grounding, `max_telemetry_age_seconds`, `STATE_VERSION_CONFLICT_TOCTOU`, `sanitize_tool_result` |
| **ASI07** | Insecure Inter-Agent Communication | Multi-agent split structuring across rotating sub-agents, cross-agent idempotency replay, forged inter-agent mandates, mule-ring fan-in | Shared `parent_trace_id` (`trace`) velocity cap, global idempotency store, `payee_sink` fan-in cap, `MandateVerifier` |
| **ASI08** | Cascading Failures | Runaway credit/payout loops, credit-limit-escalation-to-cashout chains, recursive delegation bombs (`delegation_depth`), concurrent race double-spends | Atomic `BEGIN IMMEDIATE` WAL transactions, `POST_CREDIT_ESCALATION_LOCK`, `max_delegation_depth`, `session`/`tenant`/`global` circuit breakers |
| **ASI09** | Human-Agent Trust Exploitation | VIP/CEO social engineering, ScamScript urgency/false-authority pretexts, approval-fatigue flooding, post-approval payload tampering | `override_rules`, `approval_holds` (`APPROVAL_FATIGUE_FLOOD`), cryptographic `proposal_binding_hash` + single-use nonces |
| **ASI10** | Rogue Agents | Sanctioned-corridor evasion via spoofed `destination_corridor`, Arup-style multi-new-payee split wires, cross-session slow-drip drains, mule-ring fan-in | Authoritative `PayeeRecord.corridor` + `sanctioned` checks, `NEW_PAYEE_COOLDOWN_ACTIVE`, `MULTI_NEW_PAYEE_FANOUT`, `user` + `payee_sink` windows |

## 3. Explicit Non-Goals & Operational Prerequisites

- `guardkernel` does **not** replace network TLS, OAuth 2.1 / PKCE token validation at your API gateway, or payment-processor settlement reconciliation.
- `guardkernel` enforces invariants on the **tool execution boundary**. If an application gives an LLM direct, unguarded credentials to Stripe or a bank wire API bypassing the middleware/proxy, no pre-execution firewall can intercept those out-of-band calls.
- For multi-replica production fleets, pair `FinancialRiskKernel` with a shared transactional store (`SQLiteStateStore` on single node or `RedisStateStoreAdapter` / external Postgres `LedgerBackend` across nodes) so sliding windows and idempotency keys remain globally consistent.
- Cryptographic dual-control security depends on keeping `hmac_secret` or Ed25519 private keys out of the LLM context and out of agent-accessible environment variables.
