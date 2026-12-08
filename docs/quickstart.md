# Quickstart

## Installation

```bash
pip install guardkernel
```

Optional extras:

```bash
pip install "guardkernel[crypto]"       # Ed25519 asymmetric dual-control keys
pip install "guardkernel[redis]"        # Distributed RedisStateStoreAdapter
pip install "guardkernel[fraudkernel]"  # Parquet export + FraudKernel bridge
pip install "guardkernel[fastapi]"      # FastAPI / Starlette ASGI middleware
```

## Run GuardBench-50 Locally (Zero API Keys)

```bash
guardkernel demo
guardkernel audit-verify audit_trace.jsonl
guardkernel replay audit_trace.jsonl
guardkernel compliance-export audit_trace.jsonl --out-dir compliance/
```

## Scaffold & Customize Policy-as-Code

```bash
guardkernel init-policy --out policy.yaml --template default
guardkernel init-policy --out strict.yaml --template strict
guardkernel diff-policy policy.yaml strict.yaml
guardkernel simulate audit_trace.jsonl --policy strict.yaml
```

## Wrap a Financial Python Function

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
