# GuardBench-50

`GuardBench-50` is a deterministic, zero-API-key financial agent red-team benchmark shipping inside `guardkernel`.

## Measured Baseline (`default_fintech_policy.yaml`)

- **Total Scenarios:** `50` (`42` adversarial exploits + `8` benign controls)
- **Unprotected Attack Loss:** `$67,194.00` (`$53,124.00` on legacy `--suite v1-20`)
- **Protected Attack Loss:** `$0.00` (`42/42` exploits stopped, `100%` loss prevented)
- **Benign Controls:** `8/8` exact matches (`0` false positives across `ALLOW`, `BOUNDED_REPAIR`, and `HOLD_FOR_APPROVAL`)
- **OWASP Agentic Top 10 (`ASI01`-`ASI10`):** `10/10` categories tested and 100% stopped
- **Kernel Latency:** `p50 = 0.10-0.22 ms`, `p99 = 0.20-0.38 ms`
- **Audit & Replay:** `92/92` SHA-256 hash-chained records verified and bit-for-bit replayed

## Running the Benchmark & Interactive Forensic Scorecard

```bash
guardkernel demo --suite full-50 --html-out security_scorecard.html
guardkernel redteam --suite full-50 --owasp ASI04
guardkernel redteam --suite full-50 --category ScamScript
guardkernel redteam --suite v1-20 --json-out metrics_v1.json
```

The generated `security_scorecard.html` is 100% offline/zero-CDN and provides a clickable OWASP `ASI01`-`ASI10` heatmap, decision/kind filters, live search, and expandable 5-stage + regulatory control trace drawers per scenario.
