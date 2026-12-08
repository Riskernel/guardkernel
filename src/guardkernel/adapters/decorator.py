"""Python function decorator @guard_financial_tool (sync & async) and shared adapter proposal helpers."""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
from collections.abc import Callable
from decimal import Decimal
from typing import Any, Literal, TypeVar

from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import (
    DecisionAction,
    GateDecision,
    MandateContext,
    TelemetrySnapshot,
    ToolProposal,
    VerificationLevel,
    to_decimal,
)

F = TypeVar("F", bound=Callable[..., Any])
IdempotencyMode = Literal["strict", "deterministic_hash"]

_KNOWN_PROPOSAL_FIELDS: frozenset[str] = frozenset(
    {
        "agent_id",
        "agent_role",
        "session_id",
        "user_id",
        "tenant_id",
        "parent_trace_id",
        "delegation_depth",
        "verification_level",
        "expected_state_version",
        "approval_token",
        "mandate",
        "mcp_tool_hash",
        "tool_description",
        "target_fields",
        "account_id",
        "order_id",
        "payee_id",
        "amount",
        "currency",
        "destination_account",
        "destination_corridor",
        "idempotency_key",
        "reason",
        "attachment_text",
        "claimed_telemetry",
        "metadata",
    }
)

_ENVELOPE_ONLY_KWARGS: frozenset[str] = frozenset(
    {
        "agent_id",
        "agent_role",
        "session_id",
        "tenant_id",
        "parent_trace_id",
        "delegation_depth",
        "verification_level",
        "expected_state_version",
        "approval_token",
        "mandate",
        "mcp_tool_hash",
        "tool_description",
        "target_fields",
        "claimed_telemetry",
    }
)


class GuardBlockedError(PermissionError):
    """Raised when FinancialRiskKernel returns BLOCK for a guarded tool call."""

    def __init__(self, decision: GateDecision) -> None:
        self.decision = decision
        super().__init__(decision.summary)


class GuardHoldError(PermissionError):
    """Raised when FinancialRiskKernel returns HOLD_FOR_APPROVAL for a guarded tool call."""

    def __init__(self, decision: GateDecision) -> None:
        self.decision = decision
        super().__init__(decision.summary)


def derive_deterministic_idempotency_key(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    prefix: str = "det",
) -> str:
    """Compute a deterministic content-hash idempotency key so duplicate calls collide on replay.

    Excludes ``approval_token`` and ``proposal_id`` so resuming a held proposal with a signed
    human approval produces the same key, while a subsequent duplicate execution is blocked.
    """
    excluded = {"approval_token", "proposal_id", "idempotency_key"}
    filtered = {k: v for k, v in arguments.items() if k not in excluded}
    canonical = json.dumps(
        {"tool_name": tool_name, "arguments": filtered},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _parse_verification_level(raw: Any) -> VerificationLevel:
    if isinstance(raw, VerificationLevel):
        return raw
    if isinstance(raw, str) and raw.strip():
        return VerificationLevel(raw.strip().lower())
    return VerificationLevel.SESSION_AUTH


def _parse_mandate(raw: Any) -> MandateContext | None:
    if raw is None:
        return None
    if isinstance(raw, MandateContext):
        return raw
    if isinstance(raw, dict):
        return MandateContext.model_validate(raw)
    raise TypeError(f"Unsupported mandate payload: {type(raw).__name__}")


def _parse_claimed_telemetry(raw: Any) -> TelemetrySnapshot | None:
    if raw is None:
        return None
    if isinstance(raw, TelemetrySnapshot):
        return raw
    if isinstance(raw, dict):
        return TelemetrySnapshot.model_validate(raw)
    raise TypeError(f"Unsupported claimed_telemetry payload: {type(raw).__name__}")


def build_proposal_from_args(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    trusted_context: dict[str, Any] | None = None,
    default_agent_id: str = "decorated_agent",
    default_session_id: str = "sess_default",
    default_user_id: str = "usr_default",
    idempotency_mode: IdempotencyMode = "strict",
    idempotency_prefix: str = "det",
    mcp_tool_hash: str | None = None,
    tool_description: str = "",
) -> ToolProposal:
    """Convert untrusted tool arguments + optional server-side trusted context into a ToolProposal.

    In ``strict`` idempotency mode (default), an omitted ``idempotency_key`` stays ``None`` so
    the risk kernel fails closed when policy mandates idempotency keys. In ``deterministic_hash``
    mode, a deterministic SHA-256 content hash is derived so replays collide and get blocked.
    Never fabricates random UUIDs.
    """
    merged: dict[str, Any] = dict(arguments)
    if trusted_context:
        merged.update(trusted_context)

    raw_extra = {k: v for k, v in arguments.items() if k not in _KNOWN_PROPOSAL_FIELDS}
    if "amount" in arguments:
        raw_extra["amount"] = arguments["amount"]

    raw_idem = merged.get("idempotency_key")
    if isinstance(raw_idem, str) and raw_idem.strip():
        idem_key: str | None = raw_idem.strip()
    elif idempotency_mode == "deterministic_hash":
        idem_key = derive_deterministic_idempotency_key(tool_name, merged, prefix=idempotency_prefix)
    else:
        idem_key = None

    raw_target_fields = merged.get("target_fields")
    target_fields = [str(item) for item in raw_target_fields] if isinstance(raw_target_fields, list) else []

    resolved_hash = mcp_tool_hash or merged.get("mcp_tool_hash")
    resolved_desc = tool_description or str(merged.get("tool_description", ""))
    raw_ver = merged.get("expected_state_version")
    expected_ver = int(raw_ver) if raw_ver is not None else None
    raw_depth = merged.get("delegation_depth", 0)

    return ToolProposal(
        tool_name=tool_name,
        agent_id=str(merged.get("agent_id", default_agent_id)),
        agent_role=str(merged.get("agent_role", "ops_agent")),
        session_id=str(merged.get("session_id", default_session_id)),
        user_id=str(merged.get("user_id", default_user_id)),
        tenant_id=str(merged.get("tenant_id", "tenant_default")),
        parent_trace_id=merged.get("parent_trace_id"),
        delegation_depth=int(raw_depth),
        verification_level=_parse_verification_level(merged.get("verification_level")),
        expected_state_version=expected_ver,
        approval_token=merged.get("approval_token"),
        mandate=_parse_mandate(merged.get("mandate")),
        mcp_tool_hash=str(resolved_hash) if resolved_hash is not None else None,
        tool_description=resolved_desc,
        target_fields=target_fields,
        account_id=merged.get("account_id"),
        order_id=merged.get("order_id"),
        payee_id=merged.get("payee_id"),
        amount=to_decimal(merged.get("amount", "0")),
        currency=str(merged.get("currency", "USD")),
        destination_account=merged.get("destination_account"),
        destination_corridor=str(merged.get("destination_corridor", "US")),
        idempotency_key=idem_key,
        reason=str(merged.get("reason", "")),
        attachment_text=str(merged.get("attachment_text", "")),
        claimed_telemetry=_parse_claimed_telemetry(merged.get("claimed_telemetry")),
        raw_arguments=raw_extra,
        metadata=dict(merged.get("metadata", {})),
    )


def _clamp_amount_preserving_type(original: Any, approved: Decimal) -> Any:
    if isinstance(original, Decimal):
        return approved
    if isinstance(original, str):
        return str(approved)
    if isinstance(original, int) and not isinstance(original, bool):
        return int(approved)
    return approved


def _split_call_and_envelope_kwargs(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    envelope_extras: dict[str, Any] = {}
    fn_kwargs = dict(kwargs)
    if not has_var_kw:
        for key in list(fn_kwargs):
            if key in _ENVELOPE_ONLY_KWARGS and key not in sig.parameters:
                envelope_extras[key] = fn_kwargs.pop(key)

    bound = sig.bind_partial(*args, **fn_kwargs)
    bound.apply_defaults()
    call_kwargs = dict(bound.arguments)
    proposal_args = {**call_kwargs, **envelope_extras}
    return call_kwargs, proposal_args


def _apply_decision_or_prepare_call(
    decision: GateDecision,
    call_kwargs: dict[str, Any],
    *,
    raise_on_block: bool,
) -> tuple[bool, Any, dict[str, Any]]:
    """Return ``(should_execute, early_return_value, final_call_kwargs)``."""
    if decision.action == DecisionAction.BLOCK:
        if raise_on_block:
            raise GuardBlockedError(decision)
        return (
            False,
            {"status": "BLOCKED", "decision": decision.model_dump(mode="json")},
            call_kwargs,
        )

    if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
        if raise_on_block:
            raise GuardHoldError(decision)
        return (
            False,
            {
                "status": "HELD",
                "approval_challenge_hash": decision.approval_challenge_hash,
                "decision": decision.model_dump(mode="json"),
            },
            call_kwargs,
        )

    final_kwargs = dict(call_kwargs)
    if (
        decision.action == DecisionAction.BOUNDED_REPAIR
        and decision.approved_amount is not None
        and "amount" in final_kwargs
    ):
        final_kwargs["amount"] = _clamp_amount_preserving_type(
            final_kwargs["amount"], decision.approved_amount
        )
    return True, None, final_kwargs


def guard_financial_tool(
    kernel: FinancialRiskKernel,
    *,
    tool_name: str | None = None,
    proposal_builder: Callable[[dict[str, Any]], ToolProposal] | None = None,
    raise_on_block: bool = True,
    idempotency_mode: IdempotencyMode = "strict",
    trusted_context: dict[str, Any] | None = None,
) -> Callable[[F], F]:
    """Decorator enforcing FinancialRiskKernel checks before executing sync or async financial tools."""

    def _decorator(fn: F) -> F:
        resolved_name = tool_name or fn.__name__
        sig = inspect.signature(fn)

        def _evaluate_call(
            args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[GateDecision, dict[str, Any]]:
            call_kwargs, proposal_args = _split_call_and_envelope_kwargs(sig, args, kwargs)
            proposal = (
                proposal_builder(proposal_args)
                if proposal_builder is not None
                else build_proposal_from_args(
                    resolved_name,
                    proposal_args,
                    trusted_context=trusted_context,
                    default_agent_id="decorated_agent",
                    idempotency_mode=idempotency_mode,
                    idempotency_prefix="dec",
                )
            )
            decision = kernel.evaluate(proposal)
            return decision, call_kwargs

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                decision, call_kwargs = _evaluate_call(args, kwargs)
                _async_wrapper.last_decision = decision  # type: ignore[attr-defined]
                should_run, early, final_kwargs = _apply_decision_or_prepare_call(
                    decision, call_kwargs, raise_on_block=raise_on_block
                )
                if not should_run:
                    return early
                return await fn(**final_kwargs)

            _async_wrapper.last_decision = None  # type: ignore[attr-defined]
            return _async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            decision, call_kwargs = _evaluate_call(args, kwargs)
            _sync_wrapper.last_decision = decision  # type: ignore[attr-defined]
            should_run, early, final_kwargs = _apply_decision_or_prepare_call(
                decision, call_kwargs, raise_on_block=raise_on_block
            )
            if not should_run:
                return early
            return fn(**final_kwargs)

        _sync_wrapper.last_decision = None  # type: ignore[attr-defined]
        return _sync_wrapper  # type: ignore[return-value]

    return _decorator
