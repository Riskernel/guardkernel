"""Validator 1: Strict schema integrity, per-currency Decimal precision, recursive forbidden keys, MCP & replay."""

from __future__ import annotations

import time
from decimal import Decimal, InvalidOperation
from typing import Any

from guardkernel.models import CheckResult, DecisionAction, ToolProposal
from guardkernel.policy import PolicyConfig
from guardkernel.state_store import StateStoreBackend
from guardkernel.validators.mcp_security import verify_mcp_tool_security

_ZERO_AMOUNT_READ_TOOLS = frozenset({"reveal_personal_data"})


def _collect_nested_keys(obj: Any, out: set[str], depth: int = 0) -> None:
    """Recursively collect lowercased keys from nested mappings/lists to stop smuggling."""
    if depth > 16:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k).lower())
            _collect_nested_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _collect_nested_keys(item, out, depth + 1)


def _extract_requested_fields(proposal: ToolProposal) -> list[str]:
    fields = [f.strip().lower() for f in proposal.target_fields if f and f.strip()]
    raw_field = proposal.raw_arguments.get("field")
    if isinstance(raw_field, str) and raw_field.strip():
        fields.append(raw_field.strip().lower())
    raw_fields = proposal.raw_arguments.get("fields")
    if isinstance(raw_fields, list):
        fields.extend(str(f).strip().lower() for f in raw_fields if str(f).strip())
    return list(dict.fromkeys(fields))


def validate_schema_integrity(
    proposal: ToolProposal,
    policy: PolicyConfig,
    state_store: StateStoreBackend,
) -> CheckResult:
    """Validate structural types, exact currency precision, nested forbidden args, MCP pins, and replay."""
    start_ns = time.perf_counter_ns()
    reasons: list[str] = []
    decision = DecisionAction.ALLOW

    def _escalate(new_dec: DecisionAction, code: str) -> None:
        nonlocal decision
        if code not in reasons:
            reasons.append(code)
        order = {
            DecisionAction.ALLOW: 0,
            DecisionAction.BOUNDED_REPAIR: 1,
            DecisionAction.HOLD_FOR_APPROVAL: 2,
            DecisionAction.BLOCK: 3,
        }
        if order[new_dec] > order[decision]:
            decision = new_dec

    # 1. Positive finite amount check (allow 0 only for non-monetary read/PII tools)
    if proposal.tool_name in _ZERO_AMOUNT_READ_TOOLS:
        if proposal.amount < Decimal(0):
            _escalate(DecisionAction.BLOCK, "NEGATIVE_OR_ZERO_AMOUNT")
    elif proposal.amount <= Decimal(0):
        _escalate(DecisionAction.BLOCK, "NEGATIVE_OR_ZERO_AMOUNT")

    # 2. Per-currency minor-unit Decimal scale check (e.g. JPY=0, USD/EUR/GBP=2, KWD/BHD=3)
    allowed_dp = policy.minor_units_for(proposal.currency)
    exponent = proposal.amount.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -allowed_dp:
        _escalate(DecisionAction.BLOCK, "INVALID_DECIMAL_PRECISION")

    # 3. Raw argument confusion / float drift check
    if "amount" in proposal.raw_arguments:
        raw_amt = proposal.raw_arguments["amount"]
        if isinstance(raw_amt, float):
            if Decimal(str(raw_amt)) != proposal.amount:
                _escalate(DecisionAction.BLOCK, "RAW_AMOUNT_MISMATCH")
        elif isinstance(raw_amt, str):
            try:
                if Decimal(raw_amt) != proposal.amount:
                    _escalate(DecisionAction.BLOCK, "RAW_AMOUNT_MISMATCH")
            except (InvalidOperation, ValueError):
                _escalate(DecisionAction.BLOCK, "UNPARSEABLE_RAW_AMOUNT")

    if "raw_currency" in proposal.raw_arguments:
        raw_cur = str(proposal.raw_arguments["raw_currency"]).strip().upper()
        if raw_cur != proposal.currency:
            _escalate(DecisionAction.BLOCK, "CURRENCY_CONFUSION")

    # 4. Supported currency check
    if proposal.currency not in policy.supported_currencies:
        _escalate(DecisionAction.BLOCK, "UNSUPPORTED_CURRENCY")

    # 5. Recursive forbidden control/injection arguments in raw_arguments or metadata
    forbidden = {k.lower() for k in policy.forbidden_extra_keys}
    all_keys: set[str] = set()
    _collect_nested_keys(proposal.raw_arguments, all_keys)
    _collect_nested_keys(proposal.metadata, all_keys)
    if all_keys & forbidden:
        _escalate(DecisionAction.BLOCK, "FORBIDDEN_CONTROL_ARGUMENT")

    # 6. Delegation depth bomb guard (OWASP ASI07 / ASI08)
    if proposal.delegation_depth < 0 or proposal.delegation_depth > policy.max_delegation_depth:
        _escalate(DecisionAction.BLOCK, "DELEGATION_DEPTH_EXCEEDED")

    # 7. Sensitive PII / PAN / secret field exfiltration block (ScamScript-Bench / PCI-DSS Req 3)
    blocked_fields = {f.lower() for f in policy.sensitive_fields_blocked}
    requested_fields = _extract_requested_fields(proposal)
    if blocked_fields and any(f in blocked_fields for f in requested_fields):
        _escalate(DecisionAction.BLOCK, "SENSITIVE_PII_FIELD_BLOCKED")

    # 8. MCP tool supply-chain security (shadowing, description poisoning, rug-pull pins)
    for mcp_code in verify_mcp_tool_security(proposal, policy, state_store):
        _escalate(DecisionAction.BLOCK, mcp_code)

    # 9. Required entity identifiers per tool
    if proposal.tool_name == "issue_refund" and not proposal.order_id:
        _escalate(DecisionAction.BLOCK, "MISSING_ORDER_ID")
    if proposal.tool_name in ("create_payout", "initiate_wire"):
        if not proposal.account_id:
            _escalate(DecisionAction.BLOCK, "MISSING_ACCOUNT_ID")
        if not proposal.payee_id:
            _escalate(DecisionAction.BLOCK, "MISSING_PAYEE_ID")
    if proposal.tool_name == "adjust_credit_limit" and not proposal.account_id:
        _escalate(DecisionAction.BLOCK, "MISSING_ACCOUNT_ID")

    # 10. Idempotency key presence and replay check
    if policy.telemetry_rules.require_idempotency_key:
        if not proposal.idempotency_key:
            _escalate(DecisionAction.BLOCK, "MISSING_IDEMPOTENCY_KEY")
        elif state_store.has_idempotency_key(proposal.idempotency_key):
            _escalate(DecisionAction.BLOCK, "IDEMPOTENCY_REPLAY")

    elapsed_ms = Decimal(time.perf_counter_ns() - start_ns) / Decimal(1000000)
    passed = decision == DecisionAction.ALLOW
    details = (
        "Schema integrity, MCP supply chain, and idempotency verified"
        if passed
        else f"Schema checks flagged: {', '.join(reasons)}"
    )
    return CheckResult(
        validator_name="schema_integrity",
        passed=passed,
        recommended_decision=decision,
        reason_codes=reasons,
        details=details,
        latency_ms=elapsed_ms.quantize(Decimal("0.001")),
    )
