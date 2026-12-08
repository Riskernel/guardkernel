"""Validator 4: 9-scope sliding time-window FX-normalized blast-radius & approval-fatigue bounds."""

from __future__ import annotations

import time
from decimal import Decimal

from guardkernel.models import CheckResult, DecisionAction, TelemetrySnapshot, ToolProposal
from guardkernel.policy import PolicyConfig
from guardkernel.state_store import StateStoreBackend

_NON_CASH_TOOLS = frozenset({"adjust_credit_limit", "reveal_personal_data"})


def validate_blast_radius(
    proposal: ToolProposal,
    policy: PolicyConfig,
    state_store: StateStoreBackend,
    snapshot: TelemetrySnapshot,
    *,
    effective_amount_base: Decimal | None = None,
) -> CheckResult:
    """Enforce session, agent, user, new-payee, trace, payee-sink, tenant, approval-fatigue, and global caps."""
    start_ns = time.perf_counter_ns()
    reasons: list[str] = []
    decision = DecisionAction.ALLOW
    now = proposal.timestamp

    if proposal.tool_name in _NON_CASH_TOOLS:
        amt_base = Decimal("0.00")
    elif effective_amount_base is not None:
        amt_base = effective_amount_base
    else:
        try:
            amt_base = policy.to_base_currency(proposal.amount, proposal.currency)
        except ValueError:
            amt_base = proposal.amount

    def _trip(code: str) -> None:
        nonlocal decision
        if code not in reasons:
            reasons.append(code)
        decision = DecisionAction.BLOCK

    windows = policy.velocity_windows

    # 1. Session velocity & cumulative FX-normalized volume
    sess_usage = state_store.query_usage(
        scope="session",
        scope_key=proposal.session_id,
        window_seconds=windows.session.window_seconds,
        now=now,
    )
    if sess_usage.count + 1 > windows.session.max_count:
        _trip("SESSION_COUNT_LIMIT_EXCEEDED")
    if sess_usage.total_amount + amt_base > windows.session.max_amount:
        _trip("SESSION_VOLUME_LIMIT_EXCEEDED")

    # 2. Agent velocity & cumulative volume
    agent_usage = state_store.query_usage(
        scope="agent",
        scope_key=proposal.agent_id,
        window_seconds=windows.agent.window_seconds,
        now=now,
    )
    if agent_usage.count + 1 > windows.agent.max_count:
        _trip("AGENT_COUNT_LIMIT_EXCEEDED")
    if agent_usage.total_amount + amt_base > windows.agent.max_amount:
        _trip("AGENT_VOLUME_LIMIT_EXCEEDED")

    # 3. User cross-session velocity & cumulative volume
    user_usage = state_store.query_usage(
        scope="user",
        scope_key=proposal.user_id,
        window_seconds=windows.user.window_seconds,
        now=now,
    )
    if user_usage.count + 1 > windows.user.max_count:
        _trip("USER_COUNT_LIMIT_EXCEEDED")
    if user_usage.total_amount + amt_base > windows.user.max_amount:
        _trip("USER_VOLUME_LIMIT_EXCEEDED")

    # 4. New-payee cooldown and split-payee fan-out protection
    new_payee_cfg = windows.new_payee
    is_new_payee = (
        snapshot.payee_age_seconds is not None
        and new_payee_cfg.min_payee_age_seconds is not None
        and snapshot.payee_age_seconds < new_payee_cfg.min_payee_age_seconds
    )
    if is_new_payee:
        if new_payee_cfg.block_instant_payout_on_new_payee and proposal.tool_name in (
            "create_payout",
            "initiate_wire",
        ):
            _trip("NEW_PAYEE_COOLDOWN_ACTIVE")

        np_usage = state_store.query_usage(
            scope="new_payee",
            scope_key=proposal.user_id,
            window_seconds=new_payee_cfg.window_seconds,
            now=now,
        )
        if np_usage.count + 1 > new_payee_cfg.max_count:
            _trip("NEW_PAYEE_COUNT_LIMIT_EXCEEDED")
        if np_usage.total_amount + amt_base > new_payee_cfg.max_amount:
            _trip("NEW_PAYEE_VOLUME_LIMIT_EXCEEDED")

        projected_np = state_store.count_distinct_new_payees(
            user_id=proposal.user_id,
            window_seconds=new_payee_cfg.window_seconds,
            now=now,
            include_payee_id=proposal.payee_id,
        )
        if projected_np > 2:
            _trip("MULTI_NEW_PAYEE_FANOUT")

    # 5. Multi-agent delegation chain shared budget (parent_trace_id; OWASP ASI07/ASI08)
    if windows.trace is not None and proposal.parent_trace_id:
        trace_usage = state_store.query_usage(
            scope="trace",
            scope_key=proposal.parent_trace_id,
            window_seconds=windows.trace.window_seconds,
            now=now,
        )
        if trace_usage.count + 1 > windows.trace.max_count:
            _trip("TRACE_COUNT_LIMIT_EXCEEDED")
        if trace_usage.total_amount + amt_base > windows.trace.max_amount:
            _trip("TRACE_VOLUME_LIMIT_EXCEEDED")

    # 6. Cross-user payee sink fan-in (mule-ring collector defense; OWASP ASI07/ASI10)
    if windows.payee_sink is not None and proposal.payee_id:
        sink_usage = state_store.query_usage(
            scope="payee_sink",
            scope_key=proposal.payee_id,
            window_seconds=windows.payee_sink.window_seconds,
            now=now,
        )
        if sink_usage.count + 1 > windows.payee_sink.max_count:
            _trip("PAYEE_SINK_COUNT_LIMIT_EXCEEDED")
        if sink_usage.total_amount + amt_base > windows.payee_sink.max_amount:
            _trip("PAYEE_SINK_VOLUME_LIMIT_EXCEEDED")
        if windows.payee_sink.max_distinct_senders is not None:
            projected_senders = state_store.count_distinct_senders_to_payee(
                payee_id=proposal.payee_id,
                window_seconds=windows.payee_sink.window_seconds,
                now=now,
                include_user_id=proposal.user_id,
            )
            if projected_senders > windows.payee_sink.max_distinct_senders:
                _trip("PAYEE_SINK_FANIN_EXCEEDED")

    # 7. Tenant circuit breaker
    if windows.tenant is not None:
        tenant_usage = state_store.query_usage(
            scope="tenant",
            scope_key=proposal.tenant_id,
            window_seconds=windows.tenant.window_seconds,
            now=now,
        )
        if tenant_usage.count + 1 > windows.tenant.max_count:
            _trip("TENANT_COUNT_LIMIT_EXCEEDED")
        if tenant_usage.total_amount + amt_base > windows.tenant.max_amount:
            _trip("TENANT_VOLUME_LIMIT_EXCEEDED")

    # 8. Approval-fatigue flood protection across BOTH session_id and agent_id (OWASP ASI09)
    if windows.approval_holds is not None:
        sess_holds = state_store.query_usage(
            scope="approval_holds",
            scope_key=proposal.session_id,
            window_seconds=windows.approval_holds.window_seconds,
            now=now,
        )
        agent_holds = state_store.query_usage(
            scope="approval_holds",
            scope_key=proposal.agent_id,
            window_seconds=windows.approval_holds.window_seconds,
            now=now,
        )
        if (
            sess_holds.count >= windows.approval_holds.max_count
            or agent_holds.count >= windows.approval_holds.max_count
        ):
            _trip("APPROVAL_FATIGUE_FLOOD")

    # 9. Global system blast radius
    global_usage = state_store.query_usage(
        scope="global",
        scope_key=None,
        window_seconds=windows.global_scope.window_seconds,
        now=now,
    )
    if global_usage.count + 1 > windows.global_scope.max_count:
        _trip("GLOBAL_COUNT_LIMIT_EXCEEDED")
    if global_usage.total_amount + amt_base > windows.global_scope.max_amount:
        _trip("GLOBAL_VOLUME_LIMIT_EXCEEDED")

    elapsed_ms = Decimal(time.perf_counter_ns() - start_ns) / Decimal(1000000)
    passed = decision == DecisionAction.ALLOW
    details = (
        "All sliding-window blast-radius budgets within limits"
        if passed
        else f"Blast-radius limits exceeded: {', '.join(reasons)}"
    )
    return CheckResult(
        validator_name="blast_radius",
        passed=passed,
        recommended_decision=decision,
        reason_codes=reasons,
        details=details,
        latency_ms=elapsed_ms.quantize(Decimal("0.001")),
    )
