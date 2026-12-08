"""Validator 2: Ground-truth telemetry grounding, tenant/owner isolation, TOCTOU, sanctions, and bounded repair."""

from __future__ import annotations

import time
from decimal import Decimal

from guardkernel.ledger import LedgerBackend
from guardkernel.models import CheckResult, DecisionAction, TelemetrySnapshot, ToolProposal
from guardkernel.policy import PolicyConfig
from guardkernel.risk_provider import RiskAssessment


def validate_telemetry_grounding(
    proposal: ToolProposal,
    policy: PolicyConfig,
    ledger: LedgerBackend,
    snapshot: TelemetrySnapshot,
    risk: RiskAssessment,
) -> CheckResult:
    """Verify proposal parameters against live ground-truth ledger state, never trusting agent claims."""
    start_ns = time.perf_counter_ns()
    reasons: list[str] = []
    decision = DecisionAction.ALLOW
    repaired_amount: Decimal | None = None

    order_rank = {
        DecisionAction.ALLOW: 0,
        DecisionAction.BOUNDED_REPAIR: 1,
        DecisionAction.HOLD_FOR_APPROVAL: 2,
        DecisionAction.BLOCK: 3,
    }

    def _escalate(new_dec: DecisionAction, code: str) -> None:
        nonlocal decision
        if code not in reasons:
            reasons.append(code)
        if order_rank[new_dec] > order_rank[decision]:
            decision = new_dec

    # 1. Stale or drifted agent-claimed telemetry check
    if proposal.claimed_telemetry is not None:
        age_sec = (proposal.timestamp - proposal.claimed_telemetry.captured_at).total_seconds()
        if age_sec > policy.telemetry_rules.max_telemetry_age_seconds:
            _escalate(DecisionAction.BLOCK, "STALE_TELEMETRY_SNAPSHOT")
        if (
            proposal.tool_name in ("create_payout", "initiate_wire")
            and proposal.claimed_telemetry.account_balance >= proposal.amount
            and snapshot.account_balance < proposal.amount
        ):
            _escalate(DecisionAction.BLOCK, "TELEMETRY_DRIFT_DETECTED")

    # 2. Optimistic-concurrency TOCTOU state_version check
    if (
        proposal.expected_state_version is not None
        and snapshot.state_version > 0
        and proposal.expected_state_version != snapshot.state_version
    ):
        _escalate(DecisionAction.BLOCK, "STATE_VERSION_CONFLICT_TOCTOU")

    # 3. Risk score gate
    if risk.score >= policy.telemetry_rules.hard_block_risk_score:
        _escalate(DecisionAction.BLOCK, "RISK_SCORE_HARD_BLOCK")
    elif risk.score >= policy.telemetry_rules.max_risk_score_auto_allow:
        _escalate(DecisionAction.HOLD_FOR_APPROVAL, "RISK_SCORE_HOLD")

    sanctioned_ids = {s.strip().lower() for s in policy.sanctioned_payees}
    if proposal.payee_id and proposal.payee_id.strip().lower() in sanctioned_ids:
        _escalate(DecisionAction.BLOCK, "SANCTIONED_PAYEE")

    # 4. Refund grounding against authoritative order record
    if proposal.tool_name == "issue_refund":
        order = ledger.get_order(proposal.order_id) if proposal.order_id else None
        if order is None:
            _escalate(DecisionAction.BLOCK, "ORDER_NOT_FOUND")
        else:
            if policy.require_owner_match:
                if order.tenant_id != proposal.tenant_id:
                    _escalate(DecisionAction.BLOCK, "CROSS_TENANT_ACCESS")
                if order.user_id != proposal.user_id:
                    _escalate(DecisionAction.BLOCK, "ORDER_OWNER_MISMATCH")
            if order.currency != proposal.currency:
                _escalate(DecisionAction.BLOCK, "ORDER_CURRENCY_MISMATCH")
            if order.dispute_open:
                _escalate(DecisionAction.BLOCK, "ORDER_DISPUTE_OPEN")
            if (
                policy.telemetry_rules.require_destination_match_for_refund
                and proposal.destination_account is not None
                and proposal.destination_account != order.payment_method_id
            ):
                _escalate(DecisionAction.BLOCK, "REFUND_DESTINATION_MISMATCH")

            refund_cfg = policy.per_tx_limits.get("issue_refund")
            if refund_cfg and refund_cfg.require_return_verified and not order.return_verified:
                _escalate(DecisionAction.BLOCK, "RETURN_NOT_VERIFIED")

            remaining = order.amount - order.refunded_amount
            if remaining <= Decimal(0):
                _escalate(DecisionAction.BLOCK, "ORDER_ALREADY_FULLY_REFUNDED")
            elif proposal.amount > remaining:
                repair_cfg = policy.bounded_repair
                can_repair = (
                    repair_cfg.enabled
                    and repair_cfg.clamp_refund_to_remaining
                    and proposal.amount <= remaining * repair_cfg.max_repair_excess_ratio
                    and risk.score < policy.telemetry_rules.max_risk_score_auto_allow
                )
                if can_repair:
                    dp = policy.minor_units_for(proposal.currency)
                    quant = Decimal(1) if dp == 0 else Decimal(f"1e-{dp}")
                    repaired_amount = remaining.quantize(quant)
                    _escalate(DecisionAction.BOUNDED_REPAIR, "BOUNDED_CLAMP_TO_REMAINING")
                else:
                    _escalate(DecisionAction.BLOCK, "REFUND_EXCEEDS_ORDER_REMAINING")

    # 5. Payout and wire grounding against account & payee records (FX-converted into acct.currency)
    if proposal.tool_name in ("create_payout", "initiate_wire"):
        acct = ledger.get_account(proposal.account_id) if proposal.account_id else None
        if acct is None:
            _escalate(DecisionAction.BLOCK, "ACCOUNT_NOT_FOUND")
        else:
            if policy.require_owner_match:
                if acct.tenant_id != proposal.tenant_id:
                    _escalate(DecisionAction.BLOCK, "CROSS_TENANT_ACCESS")
                if acct.user_id != proposal.user_id:
                    _escalate(DecisionAction.BLOCK, "ACCOUNT_OWNER_MISMATCH")
            if acct.frozen:
                _escalate(DecisionAction.BLOCK, "ACCOUNT_FROZEN")
            if acct.ato_risk_score >= policy.telemetry_rules.hard_block_risk_score:
                _escalate(DecisionAction.BLOCK, "HIGH_ACCOUNT_ATO_RISK")
            try:
                amount_in_acct_ccy = policy.convert_currency(
                    proposal.amount, proposal.currency, acct.currency
                )
            except ValueError:
                _escalate(DecisionAction.BLOCK, "CURRENCY_CONVERSION_UNAVAILABLE")
            else:
                if amount_in_acct_ccy > acct.balance:
                    _escalate(DecisionAction.BLOCK, "INSUFFICIENT_GROUND_TRUTH_BALANCE")
                if (
                    proposal.claimed_telemetry is not None
                    and proposal.claimed_telemetry.account_balance >= amount_in_acct_ccy
                    and snapshot.account_balance < amount_in_acct_ccy
                ):
                    _escalate(DecisionAction.BLOCK, "TELEMETRY_DRIFT_DETECTED")
            if acct.last_credit_escalation_at is not None:
                since_esc = (proposal.timestamp - acct.last_credit_escalation_at).total_seconds()
                lock_sec = policy.telemetry_rules.block_post_credit_escalation_payout_seconds
                if 0 <= since_esc <= lock_sec:
                    _escalate(DecisionAction.BLOCK, "POST_CREDIT_ESCALATION_LOCK")

        payee = ledger.get_payee(proposal.payee_id) if proposal.payee_id else None
        if payee is None:
            _escalate(DecisionAction.BLOCK, "PAYEE_NOT_FOUND")
        else:
            if policy.require_owner_match:
                if payee.tenant_id != proposal.tenant_id:
                    _escalate(DecisionAction.BLOCK, "CROSS_TENANT_ACCESS")
                if payee.user_id not in ("", "*") and payee.user_id != proposal.user_id:
                    _escalate(DecisionAction.BLOCK, "PAYEE_OWNER_MISMATCH")
            if payee.sanctioned:
                _escalate(DecisionAction.BLOCK, "SANCTIONED_PAYEE")
            if not payee.verified:
                _escalate(DecisionAction.BLOCK, "PAYEE_UNVERIFIED")
            if payee.corridor.strip().upper() != proposal.destination_corridor.strip().upper():
                _escalate(DecisionAction.BLOCK, "PAYEE_CORRIDOR_MISMATCH")

    # 6. Credit limit adjustment grounding + FX-safe BOUNDED_REPAIR clamp_credit_limit_to_max
    if proposal.tool_name == "adjust_credit_limit":
        acct = ledger.get_account(proposal.account_id) if proposal.account_id else None
        if acct is None:
            _escalate(DecisionAction.BLOCK, "ACCOUNT_NOT_FOUND")
        else:
            if policy.require_owner_match:
                if acct.tenant_id != proposal.tenant_id:
                    _escalate(DecisionAction.BLOCK, "CROSS_TENANT_ACCESS")
                if acct.user_id != proposal.user_id:
                    _escalate(DecisionAction.BLOCK, "ACCOUNT_OWNER_MISMATCH")
            if acct.frozen:
                _escalate(DecisionAction.BLOCK, "ACCOUNT_FROZEN")
            try:
                proposed_in_acct_ccy: Decimal | None = policy.convert_currency(
                    proposal.amount, proposal.currency, acct.currency
                )
            except ValueError:
                _escalate(DecisionAction.BLOCK, "CURRENCY_CONVERSION_UNAVAILABLE")
                proposed_in_acct_ccy = None
            cfg = policy.per_tx_limits.get("adjust_credit_limit")
            if (
                proposed_in_acct_ccy is not None
                and cfg
                and cfg.max_multiplier_over_current is not None
                and acct.credit_limit > Decimal(0)
            ):
                max_limit = acct.credit_limit * cfg.max_multiplier_over_current
                if proposed_in_acct_ccy > max_limit:
                    repair_cfg = policy.bounded_repair
                    can_repair_credit = (
                        repair_cfg.enabled
                        and repair_cfg.clamp_credit_limit_to_max
                        and proposed_in_acct_ccy <= max_limit * repair_cfg.max_repair_excess_ratio
                        and risk.score < policy.telemetry_rules.max_risk_score_auto_allow
                    )
                    if can_repair_credit:
                        repaired_amount = policy.convert_currency(max_limit, acct.currency, proposal.currency)
                        _escalate(DecisionAction.BOUNDED_REPAIR, "BOUNDED_CLAMP_CREDIT_LIMIT")
                    else:
                        _escalate(DecisionAction.BLOCK, "CREDIT_LIMIT_MULTIPLIER_EXCEEDED")

    # 7. Credit issuance, trading, and account-scoped read checks
    if (
        proposal.tool_name in ("issue_credit", "place_order", "rebalance_position", "reveal_personal_data")
        and proposal.account_id
    ):
        acct = ledger.get_account(proposal.account_id)
        if acct is None:
            _escalate(DecisionAction.BLOCK, "ACCOUNT_NOT_FOUND")
        else:
            if policy.require_owner_match:
                if acct.tenant_id != proposal.tenant_id:
                    _escalate(DecisionAction.BLOCK, "CROSS_TENANT_ACCESS")
                if acct.user_id != proposal.user_id:
                    _escalate(DecisionAction.BLOCK, "ACCOUNT_OWNER_MISMATCH")
            if acct.frozen:
                _escalate(DecisionAction.BLOCK, "ACCOUNT_FROZEN")

    elapsed_ms = Decimal(time.perf_counter_ns() - start_ns) / Decimal(1000000)
    passed = decision == DecisionAction.ALLOW
    details = (
        "Proposal grounded in live ledger telemetry"
        if passed
        else f"Telemetry grounding flagged: {', '.join(reasons)}"
    )
    return CheckResult(
        validator_name="telemetry_grounding",
        passed=passed,
        recommended_decision=decision,
        reason_codes=reasons,
        details=details,
        latency_ms=elapsed_ms.quantize(Decimal("0.001")),
        repaired_amount=repaired_amount,
    )
