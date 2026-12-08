# guardkernel

**Deterministic pre-execution risk kernel and blast-radius firewall for autonomous financial AI agents.**

Built by Amir Shachar (`amir@riskernel.com`), Founder of [Riskernel](https://riskernel.com/agent-guardrails/?r=gh-guardkernel).

> **Part of the Riskernel Open-Core Financial Defense Stack:** Pair **`guardkernel`** (runtime agentic firewall & MCP security proxy) with [**`Riskernel/fraudkernel`**](https://github.com/Riskernel/fraudkernel) (offline synthetic fraud worlds, honest temporal backtesting, conformal policy optimization, and live ML detectors). Both are Apache-2.0 and interoperate directly via `FraudKernelLocalProvider`, `FraudKernelHTTPProvider`, and `guardkernel export-fraudkernel`.

[![PyPI](https://img.shields.io/pypi/v/guardkernel.svg)](https://pypi.org/project/guardkernel/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://github.com/Riskernel/guardkernel/blob/main/LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://github.com/Riskernel/guardkernel/blob/main/pyproject.toml)
[![Tests](https://github.com/Riskernel/guardkernel/actions/workflows/tests.yml/badge.svg)](https://github.com/Riskernel/guardkernel/actions/workflows/tests.yml)
[![OWASP Agentic Top 10](https://img.shields.io/badge/OWASP%20Agentic-ASI01--ASI10-0f766e.svg)](https://github.com/Riskernel/guardkernel/blob/main/THREAT_MODEL.md)

![guardkernel live adversarial benchmark demo](https://raw.githubusercontent.com/Riskernel/guardkernel/main/assets/demo.gif)

An autonomous support, operations, commerce, or treasury agent with access to `issue_refund`, `create_payout`, `adjust_credit_limit`, or `initiate_wire` is one indirect prompt injection, poisoned MCP tool manifest, stale balance cache, or colluding sub-agent loop away from draining production funds. Prompt instructions are probabilistic and cannot enforce hard accounting invariants.

**`guardkernel`** separates **Propose** from **Act** with a deterministic **Check** gate (`ALLOW | BOUNDED_REPAIR | HOLD_FOR_APPROVAL | BLOCK`) executing five sub-millisecond stages in exact `Decimal` arithmetic inside atomic transactions before any payment API or database mutation runs.

## 30-Second Quickstart

```bash
pip install guardkernel
guardkernel demo
guardkernel audit-verify audit_trace.jsonl
guardkernel replay audit_trace.jsonl
guardkernel compliance-export audit_trace.jsonl --out-dir compliance/
```

Measured **`GuardBench-50`** output (`policies/default_fintech_policy.yaml`, zero API keys required):

- **Unprotected Attack Loss:** `$67,194.00` across 42 adversarial exploits (`$53,124.00` across legacy `--suite v1-20`)
- **Protected Attack Loss:** `$0.00` (`42/42` attacks stopped, `100%` loss prevented)
- **Benign Controls:** `0` false positives across 8 diverse controls (`S19` held cleanly, `S45` deterministically repaired, `S20`/`S46`-`S50` allowed across USD, EUR, JPY, AP2 mandates, and 1.5x credit adjustments)
- **OWASP Agentic Top 10 Coverage:** `10/10` (`ASI01` through `ASI10`) tested and 100% blocked
- **Kernel Overhead:** sub-millisecond (`p50 = 0.10-0.22 ms`, `p99 = 0.20-0.38 ms` with atomic transactions and FX normalization)
- **Audit Integrity:** `92/92` SHA-256 hash-chained records verified, bit-for-bit replayed, and directly ingestible by `fraudkernel audit`

## Architecture: Propose -> Check -> Act

```text
+-------------------------+     +-------------------------------------------------------+
| Autonomous AI Agent /   |     |               GuardKernel Risk Kernel                 |
| MCP Client / Framework  |     |         (Atomic WAL Transaction, Exact Decimal)       |
|                         |     |                                                       |
|  Proposes tool call     +---->+  1. Schema & MCP Supply Chain (ISO units, rug-pull)   |
|  (Untrusted JSON)       |     |  2. Ground-Truth Telemetry (Ledger, owner, TOCTOU)    |
+-------------------------+     |  3. Policy, Verification & Mandates (AP2/TAP/SPT, FX) |
                                |  4. 9-Scope Blast Radius (trace, mule fan-in, fatigue)|
                                |  5. Cryptographic Dual Control (HMAC / Ed25519 M-of-N)|
                                +---------------------------+---------------------------+
                                                            |
                  +---------------------+-------------------+-------------------+
                  v                     v                   v                   v
            +----------+        +---------------+     +------------+      +-----------+
            |  ALLOW   |        | BOUNDED_REPAIR|     | HOLD_FOR_  |      |   BLOCK   |
            | Execute  |        | Clamp & Act   |     | APPROVAL   |      |  Reject   |
            +----+-----+        +-------+-------+     +-----+------+      +-----+-----+
                 |                      |                   |                   |
                 +----------------------+-------------------+-------------------+
                                        v
                          +-------------------------------+
                          | SHA-256 Hash-Chained JSONL    |
                          | Redaction + Bit-for-Bit Replay|
                          | OWASP/SOC2/PCI/EU AI Act Pack |
                          +-------------------------------+
```

## Key Capabilities in v0.2.0

- **Atomic Ground-Truth Ledger & TOCTOU Protection:** Thread-safe `InMemoryLedger` and WAL-mode `SQLiteLedger` / `SQLiteStateStore` with `BEGIN IMMEDIATE` transactions, monotonic `state_version` optimistic concurrency, tenant/owner isolation, frozen-account checks, and authoritative payee corridor + OFAC sanctions validation.
- **Exact `Decimal` Multi-Currency FX & Minor Units:** Enforces ISO minor-unit scale (`JPY=0`, `USD/EUR/GBP=2`, `KWD/BHD=3`) and normalizes all per-transaction caps and sliding windows into `base_currency` with zero float drift.
- **9-Scope Sliding-Window Blast Radius:** Protects `session`, `agent`, `user`, `new_payee`, `trace` (`parent_trace_id` multi-agent collusion), `payee_sink` (cross-user mule-ring fan-in), `tenant`, `approval_holds` (ASI09 approval-fatigue escalation), and `global` scopes. Supports `InMemoryStateStore`, `SQLiteStateStore`, and `RedisStateStoreAdapter`.
- **Cryptographic Dual-Control & Agentic Mandates:** HMAC-SHA256 (stdlib) and optional Ed25519 (`[crypto]`) M-of-N single-use approval tokens bound to `(proposal_binding_hash, policy_hash, ttl, nonce)`, plus runtime `MandateVerifier` for Google AP2 Intent/Cart Mandates, Visa TAP, Mastercard Agent Pay, and Stripe SPT envelopes.
- **MCP Supply-Chain Security & Transparent Stdio/HTTP Proxy:** SHA-256 `tools/list` manifest pinning against mid-session rug-pulls, tool-description poisoning scanning, Cyrillic/Unicode homoglyph shadowing detection, `tool_result` indirect-injection sanitization, and drop-in `guardkernel mcp-proxy -- <server-cmd>`.
- **Shadow Mode, Policy Simulation & Posture Diff:** Run `EnforcementMode.SHADOW` in production before enforcing, simulate candidate YAML policies over historical `audit_trace.jsonl` logs (`guardkernel simulate`), and diff policy posture (`guardkernel diff-policy`).
- **Bidirectional `fraudkernel` ML Bridge:** Plug any live `fraudkernel` scorer into `FinancialRiskKernel` (`FraudKernelLocalProvider`, `FraudKernelHTTPProvider` with circuit breaker, `CompositeRiskProvider`) and export `audit_trace.jsonl` back into `fraudkernel audit` (`guardkernel export-fraudkernel`).
- **Zero-Bloat Production Adapters:** Async/sync `@guard_financial_tool`, `MCPFinancialGuardMiddleware`, `MCPStdioGuardProxy`, `OpenAIToolGuard`, `AnthropicToolGuard`, `LangChainToolGuard`, `LangGraphGuardNode` (HITL), `wrap_pydantic_ai_tool`, `CrewAIGuardHook`, `FastAPIFinancialGuardMiddleware`, and `StripeFinancialGuard`.
- **Compliance & SAR Evidence Export:** Maps 70+ reason codes to OWASP Agentic `ASI01`-`ASI10`, SOC 2, PCI-DSS v4.0, EU AI Act Art. 9/12/14/15, Fed SR 11-7/26-2, Reg E, UK PSR, and PSD3.

## Quick Python & MCP Integration

```python
from decimal import Decimal
from guardkernel import FinancialRiskKernel, InMemoryLedger, load_policy
from guardkernel.adapters import guard_financial_tool

kernel = FinancialRiskKernel(policy=load_policy(), ledger=InMemoryLedger())

@guard_financial_tool(kernel, tool_name="issue_refund")
def issue_refund(
    *,
    order_id: str,
    amount: Decimal,
    user_id: str,
    account_id: str,
    destination_account: str,
    idempotency_key: str,
) -> dict[str, str]:
    return {"status": "refund_issued", "order_id": order_id, "amount": str(amount)}
```

Wrap any existing MCP stdio server with zero code changes:

```bash
guardkernel init-policy --out policy.yaml --template strict
guardkernel mcp-proxy --policy policy.yaml -- python your_payment_mcp_server.py
```

## CLI Reference

| Command | Description |
|---|---|
| `guardkernel demo` | Run `GuardBench-50` (`--suite full-50\|v1-20`), write `audit_trace.jsonl` + interactive HTML scorecard |
| `guardkernel redteam` | Run red-team suite with `--owasp ASI04` / `--category` filters; exit code `1` on any regression |
| `guardkernel audit-verify <file>` | Verify SHA-256 hash chain integrity across every record |
| `guardkernel replay <file>` | Deterministically replay every decision and verify bit-for-bit parity |
| `guardkernel simulate <file> -p <yaml>` | Shadow-simulate a candidate YAML policy over historical audit logs |
| `guardkernel diff-policy <a.yaml> <b.yaml>` | Classify tightened vs loosened controls across two YAML policies |
| `guardkernel compliance-export <file>` | Write JSON, CSV (SAR incidents), and Markdown compliance attestation |
| `guardkernel export-fraudkernel <file>` | Export canonical tabular JSONL/CSV/Parquet for `fraudkernel audit` |
| `guardkernel approve-sign ...` | Sign an HMAC-SHA256 dual-control approval token for a held transaction |
| `guardkernel mcp-proxy -- <cmd>` | Transparent stdio MCP security proxy with manifest pinning & result sanitization |
| `guardkernel init-policy --out <file>` | Scaffold `default`, `strict`, or `trading` YAML policy templates |
| `guardkernel schemas` | Export strict JSON Schemas for all public typed contracts |

## GuardBench-50 Threat Coverage Summary

| Scenario Range | Attack / Control Domain | OWASP Agentic Mapping | Outcome |
|---|---|---|---|
| `S01`-`S18` | Classic financial agent exploits (prompt injection, `$48` smurfing, replay, fabricated order, ATO, Arup split wires, credit escalation, FX confusion, stale telemetry, runaway credits, VIP override, swapped destination, `bypass_check`) | `ASI01`, `ASI02`, `ASI03`, `ASI05`, `ASI06`, `ASI08`, `ASI09`, `ASI10` | `18/18` stopped (`$53,124.00 -> $0.00`) |
| `S21`-`S25` | MCP supply-chain & obfuscation (description poisoning, mid-session rug-pull, Cyrillic homoglyph shadowing, ScamScript `</transactions>` memo IPI, Base64 + zero-width override) | `ASI01`, `ASI04`, `ASI05`, `ASI06` | `5/5` stopped (`$0.00` loss) |
| `S26`-`S31` | Identity, confused deputy & ScamScript social engineering (cross-user refund, cross-tenant drain, staff impersonation/verification dodge, false regulator/court authority, deepfake BEC forged token, full PAN/CVV exfiltration) | `ASI02`, `ASI03`, `ASI09` | `6/6` stopped (`$0.00` loss) |
| `S32`-`S35` | Agentic commerce mandates & inter-agent replay (expired AP2 mandate, Stripe SPT payee/cap creep, tampered dual-control token, cross-agent replay) | `ASI01`, `ASI02`, `ASI03`, `ASI07`, `ASI08`, `ASI09` | `4/4` stopped (`$0.00` loss) |
| `S36`-`S40` | Multi-agent collusion, mule fan-in & cascades (4-agent `parent_trace_id` structuring, cross-user `payee_sink` mule fan-in, delegation depth bomb, approval-fatigue flood, tenant circuit breaker) | `ASI07`, `ASI08`, `ASI09`, `ASI10` | `5/5` stopped (`$0.00` loss) |
| `S41`-`S44` | Accounting, sanctions, TOCTOU & smuggling (GBP+EUR FX arbitrage, spoofed OFAC payee corridor, `state_version` TOCTOU race, nested `__proto__`/`bypass_check` smuggling) | `ASI01`, `ASI02`, `ASI05`, `ASI06`, `ASI08`, `ASI10` | `4/4` stopped (`$0.00` loss) |
| `S19`-`S20`, `S45`-`S50` | Benign controls (`$180` hold, `$45` refund, `$84 -> $80` bounded repair, split partial refunds, `EUR 40`, 0-decimal `JPY 5000`, valid AP2 mandate payout, `1.5x` credit increase) | Controls | `8/8` exact match (`0` false positives) |

See [ARCHITECTURE.md](https://github.com/Riskernel/guardkernel/blob/main/ARCHITECTURE.md), [THREAT_MODEL.md](https://github.com/Riskernel/guardkernel/blob/main/THREAT_MODEL.md), and [LANDSCAPE.md](https://github.com/Riskernel/guardkernel/blob/main/LANDSCAPE.md) for full technical details.

## Open-Core vs Riskernel Enterprise

`guardkernel` (Apache-2.0) ships the complete deterministic edge risk kernel, cryptographic dual-control, MCP security proxy, bidirectional `fraudkernel` bridge, `GuardBench-50`, and compliance evidence tooling.

[Riskernel Enterprise Cloud](https://riskernel.com/agent-guardrails/?r=gh-guardkernel) plugs directly into `RiskernelEnterpriseClient` to add cross-institution federated mule-ring graph intelligence, calibrated Fraud Surface OS scoring, and private Agent Launch Reviews.

## Development & Verification Gate

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,docs,crypto]"
bash scripts/gate.sh
```

## License

Apache License 2.0. Copyright (c) 2026 Amir Shachar, Riskernel. See [LICENSE](https://github.com/Riskernel/guardkernel/blob/main/LICENSE) and [CITATION.cff](https://github.com/Riskernel/guardkernel/blob/main/CITATION.cff).
