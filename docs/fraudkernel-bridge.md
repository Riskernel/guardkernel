# Bidirectional FraudKernel Bridge

`guardkernel` and [`Riskernel/fraudkernel`](https://github.com/Riskernel/fraudkernel) share a clean, zero-hard-dependency contract linking offline/streaming fraud ML with runtime pre-execution gating.

## 1. Score Tool Calls Live with FraudKernel (`fraudkernel -> guardkernel`)

### In-Process (`FraudKernelLocalProvider`)

```python
from guardkernel import (
    CompositeRiskProvider,
    FinancialRiskKernel,
    FraudKernelLocalProvider,
    LocalHeuristicRiskProvider,
)

provider = CompositeRiskProvider(
    [LocalHeuristicRiskProvider(), FraudKernelLocalProvider(fraudkernel_scorer)],
    mode="max",
)
kernel = FinancialRiskKernel(risk_provider=provider)
```

`FraudKernelLocalProvider` automatically projects `ToolProposal + TelemetrySnapshot` to `fraudkernel.schema.Event` with deterministic 52-bit integer IDs (`< 2**53`) and supports `FraudKernelRiskBridge.score(proposal, telemetry, policy)`, `DetectorScorer.score_event(event)`, and `DecisionService.score(event)`.

### Over HTTP (`FraudKernelHTTPProvider`)

```python
from guardkernel import FraudKernelHTTPProvider

provider = FraudKernelHTTPProvider(
    endpoint_url="http://127.0.0.1:8080/v1/agent-risk/score",
    api_key="your-api-key",
    circuit_breaker_threshold=5,
    circuit_breaker_cooldown_seconds=30.0,
)
```

Includes a built-in circuit breaker falling back deterministically to `LocalHeuristicRiskProvider` on network errors or timeouts.

## 2. Evaluate Agent Audit Logs in FraudKernel (`guardkernel -> fraudkernel`)

`guardkernel demo` embeds ground-truth `is_fraud` and `scenario_id` in `proposal.metadata`, so `audit_trace.jsonl` ingests directly into `fraudkernel audit`, or you can export flat JSONL, CSV, or Parquet tables:

```bash
guardkernel demo --suite full-50 --audit-out audit_trace.jsonl
fraudkernel audit audit_trace.jsonl

guardkernel export-fraudkernel audit_trace.jsonl --out agent_events.csv --format csv
fraudkernel audit agent_events.csv
```
