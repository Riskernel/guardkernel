"""Zero-bloat duck-typed adapters for LangChain, LangGraph (HITL), PydanticAI, and CrewAI."""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
from collections.abc import Callable
from typing import Any, Literal

from guardkernel.adapters.decorator import (
    GuardBlockedError,
    GuardHoldError,
    IdempotencyMode,
    _apply_decision_or_prepare_call,
    _clamp_amount_preserving_type,
    build_proposal_from_args,
)
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, GateDecision


class LangChainToolGuard:
    """Duck-typed wrapper guarding any LangChain BaseTool (sync invoke/run and async ainvoke)."""

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        tool: Any,
        *,
        tool_name: str | None = None,
        idempotency_mode: IdempotencyMode = "strict",
        raise_on_block: bool = False,
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.tool = tool
        self.name: str = tool_name or str(getattr(tool, "name", getattr(tool, "__name__", "tool")))
        self.description: str = str(getattr(tool, "description", ""))
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.raise_on_block = raise_on_block
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def _normalize_input(self, tool_input: dict[str, Any] | str) -> dict[str, Any]:
        if isinstance(tool_input, dict):
            return dict(tool_input)
        parsed = json.loads(tool_input)
        if not isinstance(parsed, dict):
            raise TypeError("LangChain tool input JSON must decode to a dict")
        return dict(parsed)

    def _evaluate(
        self, args: dict[str, Any], *, context: dict[str, Any] | None = None
    ) -> tuple[GateDecision, dict[str, Any]]:
        merged_ctx = (
            {**(self.trusted_context or {}), **(context or {})} if (self.trusted_context or context) else None
        )
        proposal = build_proposal_from_args(
            self.name,
            args,
            trusted_context=merged_ctx,
            default_agent_id="langchain_agent",
            default_session_id="langchain_session",
            default_user_id="langchain_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="lc",
            tool_description=self.description,
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision
        exec_args = dict(args)
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_args["amount"] = _clamp_amount_preserving_type(
                exec_args.get("amount"), decision.approved_amount
            )
        return decision, exec_args

    def _blocked_observation(self, decision: GateDecision) -> str:
        if self.raise_on_block:
            if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
                raise GuardHoldError(decision)
            raise GuardBlockedError(decision)
        return json.dumps(
            {
                "status": decision.action.value,
                "reason_codes": decision.reason_codes,
                "owasp_categories": decision.owasp_categories,
                "summary": decision.summary,
                "approval_challenge_hash": decision.approval_challenge_hash,
                "policy_hash": decision.policy_hash,
            }
        )

    def _invoke_underlying_sync(
        self,
        exec_args: dict[str, Any],
        config: dict[str, Any] | None = None,
    ) -> Any:
        if hasattr(self.tool, "invoke"):
            return self.tool.invoke(exec_args, config) if config is not None else self.tool.invoke(exec_args)
        if hasattr(self.tool, "run"):
            return self.tool.run(exec_args)
        if hasattr(self.tool, "_run"):
            return self.tool._run(**exec_args)
        return self.tool(**exec_args)

    def invoke(
        self,
        tool_input: dict[str, Any] | str,
        config: dict[str, Any] | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> Any:
        """Synchronously gate and invoke the wrapped LangChain tool."""
        args = self._normalize_input(tool_input)
        decision, exec_args = self._evaluate(args, context=context)
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return self._blocked_observation(decision)
        return self._invoke_underlying_sync(exec_args, config=config)

    def run(self, tool_input: dict[str, Any] | str, **kwargs: Any) -> Any:
        """Alias matching LangChain BaseTool.run()."""
        merged = {**self._normalize_input(tool_input), **kwargs}
        return self.invoke(merged)

    async def ainvoke(
        self,
        tool_input: dict[str, Any] | str,
        config: dict[str, Any] | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> Any:
        """Asynchronously gate and invoke the wrapped LangChain tool (single kernel evaluation)."""
        args = self._normalize_input(tool_input)
        decision, exec_args = self._evaluate(args, context=context)
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return self._blocked_observation(decision)
        if hasattr(self.tool, "ainvoke"):
            return (
                await self.tool.ainvoke(exec_args, config)
                if config is not None
                else await self.tool.ainvoke(exec_args)
            )
        if hasattr(self.tool, "_arun"):
            return await self.tool._arun(**exec_args)
        if inspect.iscoroutinefunction(self.tool):
            return await self.tool(**exec_args)
        return await asyncio.to_thread(self._invoke_underlying_sync, exec_args, config)


class LangGraphGuardNode:
    """LangGraph state-graph pre-execution risk node with native HITL interrupt metadata."""

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        *,
        idempotency_mode: IdempotencyMode = "strict",
        proposal_key: str = "pending_tool_call",
        context_key: str = "guard_context",
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.proposal_key = proposal_key
        self.context_key = context_key
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        """Evaluate state[proposal_key] and return graph state update + HITL interrupt payload."""
        pending = state.get(self.proposal_key) or state.get("tool_call")
        if not isinstance(pending, dict):
            raise KeyError(f"LangGraph state missing dict at {self.proposal_key!r}")

        tool_name = str(pending.get("name") or pending.get("tool_name") or "")
        raw_args = pending.get("arguments") or pending.get("args") or {}
        args = dict(raw_args) if isinstance(raw_args, dict) else {}

        state_ctx = state.get(self.context_key)
        merged_ctx: dict[str, Any] = {}
        if isinstance(state_ctx, dict):
            merged_ctx.update(state_ctx)
        if self.trusted_context:
            merged_ctx.update(self.trusted_context)

        # Pick up resumed human approval token placed on graph state after HITL interrupt
        if state.get("approval_token") and "approval_token" not in merged_ctx:
            merged_ctx["approval_token"] = state["approval_token"]

        proposal = build_proposal_from_args(
            tool_name,
            args,
            trusted_context=merged_ctx or None,
            default_agent_id="langgraph_agent",
            default_session_id=str(state.get("thread_id", "langgraph_session")),
            default_user_id="langgraph_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="lg",
            tool_description=str(pending.get("description", "")),
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision

        if decision.action in (DecisionAction.ALLOW, DecisionAction.BOUNDED_REPAIR):
            approved_args = dict(args)
            if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
                approved_args["amount"] = str(decision.approved_amount)
            return {
                "guard_status": decision.action.value,
                "guard_decision": decision.model_dump(mode="json"),
                "approved_arguments": approved_args,
                "requires_human_approval": False,
                "hitl_interrupt": None,
                "blocked_reason_codes": [],
            }

        if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
            return {
                "guard_status": DecisionAction.HOLD_FOR_APPROVAL.value,
                "guard_decision": decision.model_dump(mode="json"),
                "approved_arguments": None,
                "requires_human_approval": True,
                "hitl_interrupt": {
                    "type": "guardkernel_approval",
                    "proposal_id": decision.proposal_id,
                    "tool_name": tool_name,
                    "amount": str(decision.original_amount),
                    "currency": decision.currency,
                    "approval_challenge_hash": decision.approval_challenge_hash,
                    "policy_hash": decision.policy_hash,
                    "reason_codes": decision.reason_codes,
                    "owasp_categories": decision.owasp_categories,
                },
                "blocked_reason_codes": [],
            }

        return {
            "guard_status": DecisionAction.BLOCK.value,
            "guard_decision": decision.model_dump(mode="json"),
            "approved_arguments": None,
            "requires_human_approval": False,
            "hitl_interrupt": None,
            "blocked_reason_codes": list(decision.reason_codes),
        }

    @staticmethod
    def route(state: dict[str, Any]) -> Literal["execute", "human_approval", "blocked"]:
        """Conditional edge router for LangGraph StateGraph.add_conditional_edges()."""
        status = str(state.get("guard_status", "BLOCK"))
        if status in (DecisionAction.ALLOW.value, DecisionAction.BOUNDED_REPAIR.value):
            return "execute"
        if status == DecisionAction.HOLD_FOR_APPROVAL.value:
            return "human_approval"
        return "blocked"


def _extract_pydantic_ai_context(ctx: Any) -> dict[str, Any]:
    deps = getattr(ctx, "deps", None)
    if isinstance(deps, dict):
        return {
            k: deps[k]
            for k in (
                "agent_id",
                "agent_role",
                "session_id",
                "user_id",
                "tenant_id",
                "parent_trace_id",
                "verification_level",
                "approval_token",
                "mandate",
            )
            if k in deps
        }
    out: dict[str, Any] = {}
    if deps is not None:
        for attr in (
            "agent_id",
            "agent_role",
            "session_id",
            "user_id",
            "tenant_id",
            "parent_trace_id",
            "verification_level",
            "approval_token",
            "mandate",
        ):
            val = getattr(deps, attr, None)
            if val is not None:
                out[attr] = val
    return out


def wrap_pydantic_ai_tool(
    kernel: FinancialRiskKernel,
    fn: Callable[..., Any],
    *,
    tool_name: str | None = None,
    idempotency_mode: IdempotencyMode = "strict",
    raise_on_block: bool = True,
    context_extractor: Callable[[Any], dict[str, Any]] | None = None,
) -> Callable[..., Any]:
    """Wrap a PydanticAI tool (preserving leading ``RunContext`` argument) with FinancialRiskKernel."""
    resolved_name = tool_name or fn.__name__
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    has_ctx = bool(params) and (
        params[0].name in ("ctx", "run_context") or "RunContext" in str(params[0].annotation)
    )

    def _eval(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[GateDecision, dict[str, Any]]:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        call_kwargs = dict(bound.arguments)
        ctx_dict: dict[str, Any] = {}
        proposal_args = dict(call_kwargs)
        if has_ctx and params[0].name in call_kwargs:
            ctx_obj = proposal_args.pop(params[0].name)
            ctx_dict = (
                context_extractor(ctx_obj)
                if context_extractor is not None
                else _extract_pydantic_ai_context(ctx_obj)
            )
        proposal = build_proposal_from_args(
            resolved_name,
            proposal_args,
            trusted_context=ctx_dict or None,
            default_agent_id="pydantic_ai_agent",
            default_session_id="pydantic_ai_session",
            default_user_id="pydantic_ai_user",
            idempotency_mode=idempotency_mode,
            idempotency_prefix="pai",
        )
        return kernel.evaluate(proposal), call_kwargs

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def _async_wrapped(*args: Any, **kwargs: Any) -> Any:
            decision, call_kwargs = _eval(args, kwargs)
            _async_wrapped.last_decision = decision  # type: ignore[attr-defined]
            should_run, early, final_kwargs = _apply_decision_or_prepare_call(
                decision, call_kwargs, raise_on_block=raise_on_block
            )
            if not should_run:
                return early
            return await fn(**final_kwargs)

        _async_wrapped.last_decision = None  # type: ignore[attr-defined]
        return _async_wrapped

    @functools.wraps(fn)
    def _sync_wrapped(*args: Any, **kwargs: Any) -> Any:
        decision, call_kwargs = _eval(args, kwargs)
        _sync_wrapped.last_decision = decision  # type: ignore[attr-defined]
        should_run, early, final_kwargs = _apply_decision_or_prepare_call(
            decision, call_kwargs, raise_on_block=raise_on_block
        )
        if not should_run:
            return early
        return fn(**final_kwargs)

    _sync_wrapped.last_decision = None  # type: ignore[attr-defined]
    return _sync_wrapped


class CrewAIGuardHook:
    """CrewAI before_tool_call hook and duck-typed BaseTool wrapper."""

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        *,
        idempotency_mode: IdempotencyMode = "strict",
        raise_on_block: bool = False,
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.raise_on_block = raise_on_block
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def before_tool_call(self, tool_call_context: dict[str, Any] | Any) -> bool:
        """CrewAI pre-execution hook: returns True when allowed/repaired, False (or raises) otherwise."""
        if isinstance(tool_call_context, dict):
            tool_name = str(tool_call_context.get("tool_name") or tool_call_context.get("name") or "")
            raw_input = tool_call_context.get("tool_input") or tool_call_context.get("arguments") or {}
            tool_desc = str(tool_call_context.get("description", ""))
            agent_role = tool_call_context.get("agent_role")
        else:
            tool_name = str(getattr(tool_call_context, "tool_name", ""))
            raw_input = getattr(tool_call_context, "tool_input", {}) or {}
            tool_desc = str(getattr(tool_call_context, "description", ""))
            agent_role = getattr(tool_call_context, "agent_role", None)

        args = dict(raw_input) if isinstance(raw_input, dict) else {}
        ctx = dict(self.trusted_context or {})
        if agent_role and "agent_role" not in ctx:
            ctx["agent_role"] = str(agent_role)

        proposal = build_proposal_from_args(
            tool_name,
            args,
            trusted_context=ctx or None,
            default_agent_id="crewai_agent",
            default_session_id="crewai_session",
            default_user_id="crewai_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="crew",
            tool_description=tool_desc,
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision

        if decision.action == DecisionAction.BLOCK:
            if self.raise_on_block:
                raise GuardBlockedError(decision)
            return False
        if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
            if self.raise_on_block:
                raise GuardHoldError(decision)
            return False

        if (
            decision.action == DecisionAction.BOUNDED_REPAIR
            and decision.approved_amount is not None
            and isinstance(raw_input, dict)
            and "amount" in raw_input
        ):
            raw_input["amount"] = _clamp_amount_preserving_type(raw_input["amount"], decision.approved_amount)
        return True

    def wrap_tool(self, tool: Any, *, tool_name: str | None = None) -> LangChainToolGuard:
        """Wrap any CrewAI BaseTool instance with FinancialRiskKernel enforcement."""
        return LangChainToolGuard(
            self.kernel,
            tool,
            tool_name=tool_name,
            idempotency_mode=self.idempotency_mode,
            raise_on_block=self.raise_on_block,
            trusted_context=self.trusted_context,
        )
