# Competitive & Standards Landscape (2026)

Securing autonomous money-moving AI agents requires stacking complementary layers: transport & agent identity, semantic input/output filtering, deterministic pre-execution accounting invariants, and continuous fraud ML evaluation. This document explains where `guardkernel` fits alongside major 2026 frameworks and payment protocols.

## 1. Architectural Comparison Matrix

| Capability | Semantic Guardrails (NeMo Guardrails, Meta LlamaFirewall, Lakera, Pillar) | Structural Output Validators (Guardrails AI) | MCP Scanners & Generic Policy Engines (Invariant/Snyk MCP-Scan, Cisco AI Defense, OPA/Cedar) | Agentic Payment Protocols (Visa TAP, Mastercard Agent Pay, Google AP2, Stripe ACP/SPT) | **`guardkernel` (Riskernel)** |
|---|---|---|---|---|---|
| **Primary layer** | Prompt / CoT / output text classification | LLM output schema validation | MCP manifest scanning or stateless ABAC/RBAC | Agent auth (RFC 9421), scoped tokens, user mandates | **Pre-execution transactional financial risk kernel** |
| **Grounds against live ERP / order ledger** | No | No | Custom external data plumbing required | No (merchant-side ERP invisible to network) | **Native (`LedgerBackend` protocol + WAL SQLite)** |
| **Exact `Decimal` + multi-currency FX math** | No | Numeric range only | Float/JSON numbers | Rail-specific | **Exact `Decimal` + ISO minor units + FX normalization** |
| **Multi-scope sliding-window blast radius** | No | No | Stateless per-request | Coarse card/token caps | **9 sliding scopes (`session`, `agent`, `user`, `new_payee`, `trace`, `payee_sink`, `tenant`, `approval_holds`, `global`)** |
| **Cryptographic dual-control resume (`HOLD -> ALLOW`)** | Binary block | Re-ask / fix text | External workflow required | Cart signature only | **Built-in HMAC-SHA256 & Ed25519 M-of-N single-use tokens** |
| **Agentic mandate verification (AP2 / TAP / SPT)** | No | No | Custom rules | Native issuer/network side | **Runtime verifier binding mandate scope to ledger + policy** |
| **MCP rug-pull pinning + poisoning + stdio proxy** | Partial | No | Invariant/Cisco excel at scanning | No | **Built-in SHA-256 pinning, description/result sanitization, stdio/HTTP proxy** |
| **Tamper-evident audit & bit-for-bit replay** | Text logs | Validation logs | Decision logs without ledger snapshot | Settlement receipts | **SHA-256 hash chain + bit-for-bit replay + OWASP/SOC2/PCI/EU AI Act export** |
| **Financial red-team benchmark** | Generic jailbreak suites | Schema tests | Generic MCP demos | None | **`GuardBench-50` (42 exploits + 8 controls, ASI01-ASI10, 0% FP)** |

## 2. How `guardkernel` Complements Each Category

- **With Meta LlamaFirewall / NVIDIA NeMo Guardrails / Lakera / Pillar:** Keep semantic classifiers on untrusted conversational inputs and tool outputs to block text-level jailbreaks. Put `guardkernel` directly on the financial tool boundary so even a completely polite, classifier-evading prompt cannot over-refund an order, smurf payouts under a single-call cap, or drain a hijacked account.
- **With Visa TAP, Mastercard Agent Pay, Google AP2, and Stripe ACP/SPT:** Payment rails authenticate the agent and capture cryptographic user intent. `guardkernel` consumes those mandates (`MandateContext` + `MandateVerifier`) and enforces internal accounting truth (order balance, return verification, tenant boundaries, multi-agent velocity, sanctions, and dual-control) before funds move.
- **With OPA / AWS Cedar / Invariant Labs (Snyk):** OPA and Cedar provide general-purpose authorization languages; `guardkernel` ships domain-specific transactional accounting invariants, exact `Decimal` FX math, sliding-window state, bounded monetary repair, and MCP supply-chain pinning out of the box in <1 ms with zero sidecar infrastructure required.
- **With Academic Benchmarks (AgentDojo, InjecAgent, Agent Security Bench):** Academic benchmarks focus on LLM prompt-injection susceptibility across generic tools (email, Slack, toy banking). `GuardBench-50` complements them with deterministic fintech/treasury failure modes (smurfing, Arup-style split wires, credit-escalation cashouts, TOCTOU state races, approval fatigue, FX arbitrage, cross-tenant confused deputy, and ScamScript-Bench social engineering).
- **With [`Riskernel/fraudkernel`](https://github.com/Riskernel/fraudkernel):** `fraudkernel` provides offline synthetic fraud worlds, honest temporal/maturity backtesting, conformal policy optimization, and live ML detectors. `guardkernel` consumes `fraudkernel` risk scores in real time via `FraudKernelLocalProvider` / `FraudKernelHTTPProvider` and exports SHA-256 audit traces back into `fraudkernel audit`.
