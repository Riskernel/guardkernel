# guardkernel

Deterministic pre-execution risk kernel and blast-radius firewall for autonomous financial AI agents and MCP servers.

- **Exact `Decimal` accounting invariants:** Zero binary-float drift, ISO minor-unit validation (`JPY=0`, `USD/EUR/GBP=2`, `KWD/BHD=3`), and FX-normalized multi-currency caps.
- **Ground-truth telemetry & atomic TOCTOU locking:** Synchronous ledger grounding with SQLite WAL `BEGIN IMMEDIATE` transactions and monotonic `state_version` verification.
- **9-scope sliding-window blast radius:** Protects `session`, `agent`, `user`, `new_payee`, `trace` (multi-agent collusion), `payee_sink` (mule-ring fan-in), `tenant`, `approval_holds` (approval-fatigue escalation), and `global` scopes.
- **Cryptographic dual-control & agentic mandates:** HMAC-SHA256 and optional Ed25519 M-of-N single-use approval tokens, plus Google AP2, Visa TAP, Mastercard Agent Pay, and Stripe SPT mandate verification.
- **MCP supply-chain firewall:** SHA-256 manifest pinning (anti-rug-pull), tool-description poisoning scanner, homoglyph shadowing detector, tool-result sanitizer, and transparent stdio/HTTP proxy.
- **GuardBench-50:** 50 deterministic scenarios (42 attacks + 8 benign controls) covering all 10 OWASP Agentic Top 10 (`ASI01`-`ASI10`) categories (`$67,194.00` unprotected loss -> `$0.00` protected, `0` false positives, `p50 = 0.10-0.22 ms`, `92/92` SHA-256 replayed records).

Proceed to the [Quickstart](quickstart.md) or [Architecture](architecture.md).
