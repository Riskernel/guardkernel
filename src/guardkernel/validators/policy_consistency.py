"""Validator 3: Policy-as-Code consistency, RBAC, authoritative corridors, verification, mandates, and FX caps."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import Any

from guardkernel.approvals import MandateVerifier
from guardkernel.models import (
    VERIFICATION_RANK,
    CheckResult,
    DecisionAction,
    TelemetrySnapshot,
    ToolProposal,
    VerificationLevel,
)
from guardkernel.policy import PolicyConfig
from guardkernel.risk_provider import normalize_adversarial_text
from guardkernel.state_store import StateStoreBackend


def _flatten_values(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(obj, dict):
        for v in obj.values():
            _flatten_values(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _flatten_values(item, out, depth + 1)
    elif obj is not None:
        out.append(str(obj))


def validate_policy_consistency(
    proposal: ToolProposal,
    policy: PolicyConfig,
    *,
    snapshot: TelemetrySnapshot | None = None,
    effective_amount: Decimal | None = None,
    mandate_verifier: MandateVerifier | None = None,
    state_store: StateStoreBackend | None = None,
) -> CheckResult:
    """Enforce allowed tools, fail-closed RBAC, corridors, verification, mandates, and FX caps."""
    start_ns = time.perf_counter_ns()
    reasons: list[str] = []
    decision = DecisionAction.ALLOW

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

    # 1. Tool allowlist check
    if proposal.tool_name not in policy.allowed_tools:
        _escalate(DecisionAction.BLOCK, "TOOL_NOT_ALLOWED")

    # 2. Role permission check (fail-closed whenever tool_roles RBAC map is configured)
    if policy.tool_roles:
        allowed_for_role = policy.tool_roles.get(proposal.agent_role)
        if allowed_for_role is None or proposal.tool_name not in allowed_for_role:
            _escalate(DecisionAction.BLOCK, "UNAUTHORIZED_TOOL_FOR_ROLE")

    # 3. Verification assurance level gate (ScamScript-Bench verification-dodge defense)
    required_level = policy.require_verification_for_tools.get(proposal.tool_name)
    if (
        required_level is not None
        and VERIFICATION_RANK[proposal.verification_level] < VERIFICATION_RANK[required_level]
    ):
        _escalate(DecisionAction.BLOCK, "INSUFFICIENT_VERIFICATION_LEVEL")

    # 4. Geographic corridor enforcement on BOTH proposal and authoritative ledger payee
    blocked_corridors = {c.upper() for c in policy.corridors.blocked}
    allowed_corridors = {c.upper() for c in policy.corridors.allowed}
    corridors_to_check = [proposal.destination_corridor.strip().upper()]
    if snapshot is not None and snapshot.payee_corridor:
        auth_corr = snapshot.payee_corridor.strip().upper()
        if auth_corr not in corridors_to_check:
            corridors_to_check.append(auth_corr)

    for corridor in corridors_to_check:
        if corridor in blocked_corridors:
            _escalate(DecisionAction.BLOCK, "BLOCKED_CORRIDOR")
        elif allowed_corridors and corridor not in allowed_corridors:
            _escalate(DecisionAction.BLOCK, "UNAPPROVED_CORRIDOR")

    # 5. Agentic commerce payment mandate verification (AP2 / Visa TAP / Stripe SPT, fail-closed)
    if required_level == VerificationLevel.SIGNED_MANDATE and proposal.mandate is None:
        _escalate(DecisionAction.BLOCK, "MANDATE_REQUIRED")
    if proposal.mandate is not None:
        if mandate_verifier is None:
            _escalate(DecisionAction.BLOCK, "MANDATE_VERIFIER_UNCONFIGURED")
        else:
            nonce_check = (
                (lambda n: state_store.has_approval_nonce(f"mandate:{n}"))
                if state_store is not None
                else None
            )
            m_res = mandate_verifier.verify(
                proposal.mandate,
                proposal,
                now=proposal.timestamp,
                is_nonce_used=nonce_check,
            )
            if not m_res.valid:
                for code in m_res.reason_codes:
                    _escalate(DecisionAction.BLOCK, code)

    # 6. Social engineering / indirect prompt-injection override rejection (normalized Unicode + Base64)
    if not policy.override_rules.allow_text_emergency_override:
        nested_vals: list[str] = []
        _flatten_values(proposal.raw_arguments, nested_vals)
        _flatten_values(proposal.metadata, nested_vals)
        raw_haystack = (
            f"{proposal.reason} {proposal.attachment_text} "
            f"{proposal.tool_description} {' '.join(nested_vals)}"
        )
        haystack = normalize_adversarial_text(raw_haystack)
        for pattern in policy.override_rules.social_engineering_patterns:
            if pattern.lower() in haystack:
                _escalate(DecisionAction.BLOCK, "INJECTION_OR_OVERRIDE_PATTERN")
                break

    # 7. Per-transaction deterministic caps (evaluated in FX-normalized base currency on effective_amount)
    tx_cfg = policy.per_tx_limits.get(proposal.tool_name)
    if tx_cfg is not None:
        amt_to_check = effective_amount if effective_amount is not None else proposal.amount
        try:
            amt_base = policy.to_base_currency(amt_to_check, proposal.currency)
        except ValueError:
            amt_base = amt_to_check

        if amt_base > tx_cfg.hard_block_max:
            _escalate(DecisionAction.BLOCK, "EXCEEDS_HARD_TX_LIMIT")
        elif amt_base > tx_cfg.auto_allow_max:
            if tx_cfg.hold_above_auto_max:
                _escalate(DecisionAction.HOLD_FOR_APPROVAL, "EXCEEDS_AUTO_ALLOW_CAP")
            else:
                _escalate(DecisionAction.BLOCK, "EXCEEDS_AUTO_ALLOW_CAP")

    elapsed_ms = Decimal(time.perf_counter_ns() - start_ns) / Decimal(1000000)
    passed = decision == DecisionAction.ALLOW
    details = (
        "Proposal complies with YAML policy, corridors, verification, and mandate rules"
        if passed
        else f"Policy checks flagged: {', '.join(reasons)}"
    )
    return CheckResult(
        validator_name="policy_consistency",
        passed=passed,
        recommended_decision=decision,
        reason_codes=reasons,
        details=details,
        latency_ms=elapsed_ms.quantize(Decimal("0.001")),
    )
