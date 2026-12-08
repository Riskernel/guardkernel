"""Runnable example: hybrid ML + deterministic firewall bridging FraudKernel into guardkernel."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from guardkernel import (
    CompositeRiskProvider,
    FinancialRiskKernel,
    FraudKernelLocalProvider,
    InMemoryLedger,
    LocalHeuristicRiskProvider,
    load_policy,
)
from guardkernel.adapters import GuardBlockedError, StripeFinancialGuard
from guardkernel.ledger import AccountRecord, PayeeRecord


class _MockStripePayouts:
    def create(self, **kwargs: Any) -> dict[str, Any]:
        return {"id": "po_demo_001", **kwargs}


class _MockStripeClient:
    payouts = _MockStripePayouts()


class _DemoFraudKernelScorer:
    """Drop-in stand-in for fraudkernel.serve.DetectorScorer or FraudKernelRiskBridge."""

    def score_event(self, event: dict[str, Any]) -> dict[str, Any]:
        score = 0.92 if event["amount"] >= 400.0 else 0.12
        reasons = [{"code": "FK_HIGH_PAYOUT_ANOMALY", "feature": "amt_ratio_7d"}] if score > 0.5 else []
        return {"score": score, "reasons": reasons, "model_version": "fk-lgbm-v0.3"}


def main() -> None:
    now = datetime.now(UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(
        AccountRecord("acct_hybrid", "usr_merchant", Decimal("5000.00"), Decimal("1000.00"))
    )
    ledger.upsert_payee(
        PayeeRecord("payee_bank_1", "usr_merchant", "US", now - timedelta(days=45), verified=True)
    )

    hybrid_risk = CompositeRiskProvider(
        [
            LocalHeuristicRiskProvider(),
            FraudKernelLocalProvider(_DemoFraudKernelScorer()),
        ],
        mode="max",
    )
    kernel = FinancialRiskKernel(
        policy=load_policy(),
        ledger=ledger,
        risk_provider=hybrid_risk,
    )
    stripe_guard = StripeFinancialGuard(kernel, _MockStripeClient())

    # 1. Low-risk $150.00 payout (15000 cents) -> ALLOW
    payout, decision = stripe_guard.create_payout(
        amount_minor=15000,
        currency="usd",
        account_id="acct_hybrid",
        payee_id="payee_bank_1",
        user_id="usr_merchant",
        idempotency_key="hyb_idem_1",
    )
    print("Clean hybrid payout:", payout, "| risk_score:", decision.risk_score)

    # 2. High ML-risk $450.00 payout -> FraudKernel score 0.92 trips RISK_SCORE_HARD_BLOCK
    try:
        stripe_guard.create_payout(
            amount_minor=45000,
            currency="usd",
            account_id="acct_hybrid",
            payee_id="payee_bank_1",
            user_id="usr_merchant",
            idempotency_key="hyb_idem_2",
        )
    except GuardBlockedError as exc:
        print("Blocked by FraudKernel ML bridge:", exc.decision.reason_codes, exc.decision.risk_signals)


if __name__ == "__main__":
    main()
