# Policy-as-Code

Policies are declarative YAML files validated strictly by `PolicyConfig` (`extra="forbid"`). Three production templates are bundled inside the installed wheel (`importlib.resources`):

- `default_fintech_policy.yaml` (`--template default`): Balanced caps for customer support, refunds, payouts, and credit adjustments.
- `strict_treasury_policy.yaml` (`--template strict`): Tight dual-control quorum (2 approvers), mandatory MCP tool-hash pinning, and strict corridor controls.
- `trading_desk_policy.yaml` (`--template trading`): Sub-5-second telemetry freshness, order notional ceilings, and tight high-frequency loop circuit breakers.

## Shadow Mode & Historical Policy Simulation

Deploy new policies safely without risking live customer friction:

1. Run `FinancialRiskKernel(..., enforcement_mode=EnforcementMode.SHADOW)` to evaluate all 5 stages and record `would_action` in `audit_trace.jsonl` while returning `ALLOW`.
2. Replay historical audit traces against a candidate policy:

```bash
guardkernel simulate audit_trace.jsonl --policy strict.yaml --json-out sim.json
guardkernel diff-policy default.yaml strict.yaml
```

## Exact `Decimal` FX & Minor Units

Configure `base_currency`, `currency_minor_units`, and `fx_rates_to_base` in YAML. All per-transaction limits and sliding-window caps evaluate in `base_currency` with exact `Decimal` multiplication so mixed `GBP`/`EUR`/`JPY`/`USD` flows cannot arbitrage nominal caps.
