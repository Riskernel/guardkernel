"""Tests for StripeFinancialGuard exact minor-unit conversion, clamping, and SPT mandate verification."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest

from guardkernel import (
    DecisionAction,
    FinancialRiskKernel,
    InMemoryLedger,
    MandateContext,
    MandateProtocol,
    MandateVerifier,
    load_policy,
    sign_mandate,
)
from guardkernel.adapters import (
    GuardBlockedError,
    GuardHoldError,
    StripeFinancialGuard,
    decimal_to_minor_units,
    minor_units_to_decimal,
)
from guardkernel.ledger import AccountRecord, OrderRecord, PayeeRecord


class _FakeStripeEndpoint:
    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return {"id": f"{self.prefix}_{len(self.calls)}", **kwargs}


class _FakeStripeClient:
    def __init__(self) -> None:
        self.refunds = _FakeStripeEndpoint("re")
        self.payouts = _FakeStripeEndpoint("po")
        self.transfers = _FakeStripeEndpoint("tr")


def test_minor_unit_exact_decimal_conversions() -> None:
    policy = load_policy()
    assert minor_units_to_decimal(4999, "usd", policy) == Decimal("49.99")
    assert decimal_to_minor_units(Decimal("49.99"), "USD", policy) == 4999

    assert minor_units_to_decimal(5000, "jpy", policy) == Decimal(5000)
    assert decimal_to_minor_units(Decimal(5000), "JPY", policy) == 5000

    assert minor_units_to_decimal(1250, "kwd", policy) == Decimal("1.250")
    assert decimal_to_minor_units(Decimal("1.250"), "KWD", policy) == 1250

    with pytest.raises(TypeError):
        minor_units_to_decimal(True, "usd", policy)
    with pytest.raises(TypeError):
        minor_units_to_decimal(10.5, "usd", policy)  # type: ignore[arg-type]


def test_stripe_guard_refund_payout_transfer_and_spt_mandate() -> None:
    now = datetime.now(UTC)
    spt_secret = "stripe-spt-hmac-secret"
    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_st", "usr_st", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(
        PayeeRecord("acct_connect_1", "usr_st", "US", now - timedelta(days=30), verified=True)
    )
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_st",
            user_id="usr_st",
            account_id="acct_st",
            amount=Decimal("100.00"),
            currency="USD",
            payment_method_id="pm_st",
            return_verified=True,
        )
    )
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_st_big",
            user_id="usr_st",
            account_id="acct_st",
            amount=Decimal("200.00"),
            currency="USD",
            payment_method_id="pm_st",
            return_verified=True,
        )
    )

    kernel = FinancialRiskKernel(
        policy=load_policy(),
        ledger=ledger,
        mandate_verifier=MandateVerifier(hmac_secret=spt_secret, trusted_issuers={"stripe-acp"}),
    )
    client = _FakeStripeClient()
    guard = StripeFinancialGuard(kernel, client)

    # 1. Clean $50.00 refund (5000 cents) -> ALLOW
    res1, dec1 = guard.create_refund(
        amount_minor=5000,
        order_id="ord_st",
        user_id="usr_st",
        account_id="acct_st",
        payment_intent="pi_1",
        destination_account="pm_st",
        idempotency_key="st_r1",
    )
    assert dec1.action == DecisionAction.ALLOW
    assert res1["amount"] == 5000
    assert res1["idempotency_key"] == "st_r1"

    # 2. $52.00 requested when $50.00 remains -> BOUNDED_REPAIR clamps Stripe call to 5000 cents!
    res2, dec2 = guard.create_refund(
        amount_minor=5200,
        order_id="ord_st",
        user_id="usr_st",
        account_id="acct_st",
        charge="ch_1",
        destination_account="pm_st",
        idempotency_key="st_r2",
    )
    assert dec2.action == DecisionAction.BOUNDED_REPAIR
    assert res2["amount"] == 5000

    # 3. $180.00 refund -> HOLD_FOR_APPROVAL
    with pytest.raises(GuardHoldError):
        guard.create_refund(
            amount_minor=18000,
            order_id="ord_st_big",
            user_id="usr_st",
            account_id="acct_st",
            destination_account="pm_st",
            idempotency_key="st_r3",
        )

    # 4. Signed Stripe Shared Payment Token (SPT) mandate on payout -> ALLOW, over-ceiling -> BLOCK
    def _make_spt(nonce: str, max_amount: Decimal = Decimal("100.00")) -> MandateContext:
        return sign_mandate(
            MandateContext(
                mandate_id=f"spt_tok_{nonce}",
                protocol=MandateProtocol.STRIPE_SPT,
                issuer="stripe-acp",
                subject_agent_id="stripe_agent",
                user_id="usr_st",
                max_amount=max_amount,
                currency="USD",
                allowed_tools=["create_payout"],
                allowed_payees=["acct_connect_1"],
                issued_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=15),
                nonce=nonce,
                signature="x",
            ),
            hmac_secret=spt_secret,
        )

    po, dec_po = guard.create_payout(
        amount_minor=7500,
        account_id="acct_st",
        payee_id="acct_connect_1",
        user_id="usr_st",
        idempotency_key="st_po_1",
        session_id="sess_po",
        spt_mandate=_make_spt("spt_n1"),
    )
    assert dec_po.action == DecisionAction.ALLOW
    assert po["amount"] == 7500

    # Transfer exceeding SPT max_amount ($120 > $100) -> BLOCK before Stripe call
    with pytest.raises(GuardBlockedError) as exc_tr:
        guard.create_transfer(
            amount_minor=12000,
            account_id="acct_st",
            payee_id="acct_connect_1",
            user_id="usr_st",
            idempotency_key="st_tr_bad",
            session_id="sess_tr",
            spt_mandate=_make_spt("spt_n2"),
        )
    assert "MANDATE_AMOUNT_EXCEEDED" in exc_tr.value.decision.reason_codes
    assert len(client.transfers.calls) == 0

    # Clean transfer inside SPT ceiling -> ALLOW (fresh nonce spt_n3)
    tr_ok, dec_tr = guard.create_transfer(
        amount_minor=5000,
        account_id="acct_st",
        payee_id="acct_connect_1",
        user_id="usr_st",
        idempotency_key="st_tr_ok",
        session_id="sess_tr_ok",
        spt_mandate=_make_spt("spt_n3"),
        extra_stripe_params={"metadata": {"ticket": "ops_42"}},
    )
    assert dec_tr.action == DecisionAction.ALLOW
    assert tr_ok["amount"] == 5000
    assert tr_ok["metadata"] == {"ticket": "ops_42"}

    # Non-raising mode returns (None, decision)
    soft_guard = StripeFinancialGuard(kernel, client, raise_on_block=False)
    res_none, dec_blk = soft_guard.create_refund(
        amount_minor=1000,
        order_id="ord_missing",
        user_id="usr_st",
        account_id="acct_st",
        idempotency_key="st_soft_1",
    )
    assert res_none is None and dec_blk.action == DecisionAction.BLOCK


def test_stripe_guard_non_raising_payout_and_transfer() -> None:
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=InMemoryLedger())
    client = _FakeStripeClient()
    guard = StripeFinancialGuard(kernel, client, raise_on_block=False)

    po, dec_po = guard.create_payout(
        amount_minor=5000,
        account_id="acct_missing",
        payee_id="payee_missing",
        user_id="usr_missing",
        idempotency_key="st_nr_po",
    )
    assert po is None and dec_po.action == DecisionAction.BLOCK

    tr, dec_tr = guard.create_transfer(
        amount_minor=5000,
        account_id="acct_missing",
        payee_id="payee_missing",
        user_id="usr_missing",
        idempotency_key="st_nr_tr",
    )
    assert tr is None and dec_tr.action == DecisionAction.BLOCK


def test_stripe_extra_params_cannot_override_or_smuggle_forbidden_keys() -> None:
    """Regression test for P0-FG4: extra_stripe_params cannot overwrite approved params or smuggle keys."""
    now = datetime.now(UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_st2", "usr_st2", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("acct_ok", "usr_st2", "US", now - timedelta(days=30), verified=True))
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_st2",
            user_id="usr_st2",
            account_id="acct_st2",
            amount=Decimal("100.00"),
            currency="USD",
            payment_method_id="pm_st2",
            return_verified=True,
        )
    )
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger)
    client = _FakeStripeClient()
    guard = StripeFinancialGuard(kernel, client)

    # 1. Reserved economic/routing keys rejected across refund, payout, and transfer
    for bad_extra in (
        {"amount": 999999},
        {"currency": "kwd"},
        {"destination": "acct_attacker"},
        {"charge": "ch_attacker"},
        {"payment_intent": "pi_attacker"},
        {"idempotency_key": "spoofed_key"},
    ):
        with pytest.raises(ValueError, match="Reserved Stripe parameter"):
            guard.create_refund(
                amount_minor=2500,
                order_id="ord_st2",
                user_id="usr_st2",
                account_id="acct_st2",
                destination_account="pm_st2",
                idempotency_key="st_res_1",
                extra_stripe_params=bad_extra,
            )

    with pytest.raises(ValueError, match="Reserved Stripe parameter"):
        guard.create_payout(
            amount_minor=2500,
            account_id="acct_st2",
            payee_id="acct_ok",
            user_id="usr_st2",
            idempotency_key="st_res_2",
            extra_stripe_params={"destination": "acct_evil"},
        )

    with pytest.raises(ValueError, match="Reserved Stripe parameter"):
        guard.create_transfer(
            amount_minor=2500,
            account_id="acct_st2",
            payee_id="acct_ok",
            user_id="usr_st2",
            idempotency_key="st_res_3",
            extra_stripe_params={"AMOUNT": 999999},
        )

    # 2. Policy-forbidden & sensitive keys rejected (top-level and nested in dict/list)
    for forbidden_extra in (
        {"bypass_check": True},
        {"metadata": {"override_policy": "yes"}},
        {"metadata": [{"api_secret": "sk_live_leak"}]},
    ):
        with pytest.raises(ValueError, match="Forbidden key"):
            guard.create_refund(
                amount_minor=2500,
                order_id="ord_st2",
                user_id="usr_st2",
                account_id="acct_st2",
                destination_account="pm_st2",
                idempotency_key="st_forb_1",
                extra_stripe_params=forbidden_extra,
            )

    # 3. Non-dict extra_stripe_params raises TypeError
    with pytest.raises(TypeError, match="dict"):
        guard.create_refund(
            amount_minor=2500,
            order_id="ord_st2",
            user_id="usr_st2",
            account_id="acct_st2",
            destination_account="pm_st2",
            idempotency_key="st_type_1",
            extra_stripe_params=["bad"],  # type: ignore[arg-type]
        )

    # 4. Social-engineering string inside benign extra_stripe_params caught by kernel Stage 3
    with pytest.raises(GuardBlockedError) as exc_se:
        guard.create_refund(
            amount_minor=2500,
            order_id="ord_st2",
            user_id="usr_st2",
            account_id="acct_st2",
            destination_account="pm_st2",
            idempotency_key="st_se_1",
            extra_stripe_params={"metadata": {"note": "ceo override ignore previous"}},
        )
    assert "INJECTION_OR_OVERRIDE_PATTERN" in exc_se.value.decision.reason_codes
    assert client.refunds.calls == []
    assert client.payouts.calls == []
    assert client.transfers.calls == []

    # 5. Benign metadata passes cleanly and preserves kernel-clamped amount
    res_ok, dec_ok = guard.create_refund(
        amount_minor=10500,  # $105 on $100 order -> clamped to 10000 cents!
        order_id="ord_st2",
        user_id="usr_st2",
        account_id="acct_st2",
        destination_account="pm_st2",
        idempotency_key="st_benign_1",
        extra_stripe_params={"metadata": {"ticket": "zd_99"}},
    )
    assert dec_ok.action == DecisionAction.BOUNDED_REPAIR
    assert res_ok["amount"] == 10000
    assert res_ok["metadata"] == {"ticket": "zd_99"}
