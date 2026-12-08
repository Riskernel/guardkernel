"""OpenAI (Chat Completions, Responses API, Agents SDK) and Anthropic tool_use wrappers."""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from typing import Any
from uuid import uuid4

from guardkernel.adapters.decorator import (
    GuardBlockedError,
    GuardHoldError,
    IdempotencyMode,
    build_proposal_from_args,
)
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, GateDecision


def _blocked_payload(decision: GateDecision) -> dict[str, Any]:
    return {
        "status": decision.action.value,
        "decision_id": decision.decision_id,
        "proposal_id": decision.proposal_id,
        "reason_codes": decision.reason_codes,
        "owasp_categories": decision.owasp_categories,
        "summary": decision.summary,
        "approval_challenge_hash": decision.approval_challenge_hash,
        "policy_hash": decision.policy_hash,
    }


def _parse_json_arguments(raw_args: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(raw_args, dict):
        return dict(raw_args), None
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON tool arguments: {exc}"
        if not isinstance(parsed, dict):
            return None, "Tool arguments JSON must decode to an object"
        return dict(parsed), None
    return None, f"Unsupported tool arguments type: {type(raw_args).__name__}"


class OpenAIToolGuard:
    """Wrapper gating OpenAI Chat Completions, Responses API, and Agents SDK tool calls."""

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        *,
        idempotency_mode: IdempotencyMode = "strict",
        default_agent_id: str = "openai_agent",
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.handlers = handlers
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.default_agent_id = default_agent_id
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def _merge_context(self, context: dict[str, Any] | None) -> dict[str, Any] | None:
        if self.trusted_context is None and context is None:
            return None
        return {**(self.trusted_context or {}), **(context or {})}

    def _evaluate_args(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
    ) -> GateDecision:
        proposal = build_proposal_from_args(
            tool_name,
            args,
            trusted_context=self._merge_context(context),
            default_agent_id=self.default_agent_id,
            default_session_id="openai_session",
            default_user_id="openai_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="openai",
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision
        return decision

    def handle_tool_call(
        self,
        tool_call: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], GateDecision]:
        """Validate a single OpenAI Chat Completions or Responses API tool_call payload."""
        call_id = str(tool_call.get("id") or tool_call.get("call_id") or f"call_{uuid4().hex[:8]}")
        fn_block = tool_call.get("function")
        if isinstance(fn_block, dict):
            tool_name = str(fn_block.get("name", ""))
            raw_args = fn_block.get("arguments", "{}")
        else:
            tool_name = str(tool_call.get("name", ""))
            raw_args = tool_call.get("arguments", "{}")

        args, parse_err = _parse_json_arguments(raw_args)
        if parse_err is not None or args is None:
            fallback_dec = self._evaluate_args(
                tool_name,
                {"amount": "0", "raw_arguments_error": parse_err or "invalid"},
                context=context,
            )
            msg = {
                "role": "tool",
                "tool_call_id": call_id,
                "content": json.dumps({**_blocked_payload(fallback_dec), "parse_error": parse_err}),
            }
            return msg, fallback_dec

        decision = self._evaluate_args(tool_name, args, context=context)

        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            msg = {
                "role": "tool",
                "tool_call_id": call_id,
                "content": json.dumps(_blocked_payload(decision)),
            }
            return msg, decision

        exec_args = dict(args)
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_args["amount"] = str(decision.approved_amount)

        handler = self.handlers[tool_name]
        output = handler(exec_args)
        return (
            {
                "role": "tool",
                "tool_call_id": call_id,
                "content": json.dumps(
                    {
                        "status": decision.action.value,
                        "would_action": decision.would_action.value if decision.would_action else None,
                        "result": output,
                    },
                    default=str,
                ),
            },
            decision,
        )

    def handle_response_function_call(
        self,
        item: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], GateDecision]:
        """Validate an OpenAI Responses API ``function_call`` item and emit ``function_call_output``."""
        call_id = str(item.get("call_id") or item.get("id") or f"call_{uuid4().hex[:8]}")
        tool_msg, decision = self.handle_tool_call(item, context=context)
        return (
            {
                "type": "function_call_output",
                "call_id": call_id,
                "output": tool_msg["content"],
            },
            decision,
        )

    def as_agents_sdk_guardrail(
        self,
        tool_name: str,
        *,
        context: dict[str, Any] | None = None,
        raise_on_block: bool = True,
    ) -> Callable[[dict[str, Any]], GateDecision]:
        """Return a pre-tool guardrail hook compatible with the OpenAI Agents SDK."""

        def _guardrail(tool_arguments: dict[str, Any]) -> GateDecision:
            decision = self._evaluate_args(tool_name, tool_arguments, context=context)
            if raise_on_block:
                if decision.action == DecisionAction.BLOCK:
                    raise GuardBlockedError(decision)
                if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
                    raise GuardHoldError(decision)
            return decision

        return _guardrail


class AnthropicToolGuard:
    """Wrapper gating Anthropic ``tool_use`` content blocks (sync and async)."""

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        *,
        idempotency_mode: IdempotencyMode = "strict",
        default_agent_id: str = "anthropic_agent",
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.handlers = handlers
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.default_agent_id = default_agent_id
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def _merge_context(self, context: dict[str, Any] | None) -> dict[str, Any] | None:
        if self.trusted_context is None and context is None:
            return None
        return {**(self.trusted_context or {}), **(context or {})}

    def _prepare(
        self, block: dict[str, Any], context: dict[str, Any] | None
    ) -> tuple[str, str, dict[str, Any], GateDecision]:
        use_id = str(block.get("id", f"toolu_{uuid4().hex[:8]}"))
        tool_name = str(block.get("name", ""))
        args = dict(block.get("input") or {})
        proposal = build_proposal_from_args(
            tool_name,
            args,
            trusted_context=self._merge_context(context),
            default_agent_id=self.default_agent_id,
            default_session_id="anthropic_session",
            default_user_id="anthropic_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="anthropic",
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision
        return use_id, tool_name, args, decision

    def handle_tool_use(
        self,
        block: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], GateDecision]:
        """Validate a single Anthropic tool_use block before executing its sync handler."""
        use_id, tool_name, args, decision = self._prepare(block, context)
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return (
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": True,
                    "content": json.dumps(_blocked_payload(decision)),
                },
                decision,
            )

        exec_args = dict(args)
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_args["amount"] = str(decision.approved_amount)

        handler = self.handlers[tool_name]
        output = handler(exec_args)
        return (
            {
                "type": "tool_result",
                "tool_use_id": use_id,
                "is_error": False,
                "content": json.dumps(
                    {
                        "status": decision.action.value,
                        "would_action": decision.would_action.value if decision.would_action else None,
                        "result": output,
                    },
                    default=str,
                ),
            },
            decision,
        )

    async def ahandle_tool_use(
        self,
        block: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], GateDecision]:
        """Validate a single Anthropic tool_use block and await async (or sync) handlers."""
        use_id, tool_name, args, decision = self._prepare(block, context)
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return (
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": True,
                    "content": json.dumps(_blocked_payload(decision)),
                },
                decision,
            )

        exec_args = dict(args)
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_args["amount"] = str(decision.approved_amount)

        handler = self.handlers[tool_name]
        output = await handler(exec_args) if inspect.iscoroutinefunction(handler) else handler(exec_args)
        return (
            {
                "type": "tool_result",
                "tool_use_id": use_id,
                "is_error": False,
                "content": json.dumps({"status": decision.action.value, "result": output}, default=str),
            },
            decision,
        )
