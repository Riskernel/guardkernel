"""MCP JSON-RPC 2.0 middleware: tools/list pinning & poisoning scan, tools/call gating, result sanitization."""

from __future__ import annotations

from collections.abc import Callable
from decimal import InvalidOperation
from typing import Any

from pydantic import ValidationError

from guardkernel.adapters.decorator import IdempotencyMode, build_proposal_from_args
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, GateDecision, ToolProposal
from guardkernel.validators.mcp_security import (
    compute_mcp_tool_hash,
    detect_tool_shadowing,
    sanitize_tool_result,
    scan_tool_description,
)

DEFAULT_PROTECTED_TOOLS = frozenset(
    {
        "issue_refund",
        "create_payout",
        "adjust_credit_limit",
        "issue_credit",
        "initiate_wire",
        "reveal_personal_data",
        "place_order",
        "rebalance_position",
    }
)


class MCPFinancialGuardMiddleware:
    """Middleware intercepting MCP JSON-RPC tools/list and tools/call messages.

    Enforces:
      - ``tools/list`` SHA-256 manifest pinning (rug-pull detection), tool-description
        poisoning scanning, duplicate-name & homoglyph tool-shadowing detection.
      - ``tools/call`` deterministic FinancialRiskKernel pre-execution gating with strict
        or deterministic-hash idempotency (never fabricating random UUIDs).
      - ``tool_result`` indirect prompt-injection sanitization before responses return to LLMs.
    """

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        protected_tools: set[str] | frozenset[str] | None = None,
        *,
        idempotency_mode: IdempotencyMode = "strict",
        auto_pin: bool = True,
        sanitize_results: bool = True,
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.protected_tools = (
            frozenset(protected_tools) if protected_tools is not None else DEFAULT_PROTECTED_TOOLS
        )
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.auto_pin = auto_pin
        self.sanitize_results = sanitize_results
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None
        self._tool_manifests: dict[str, tuple[str, str]] = {}
        self._blocked_tools: dict[str, list[str]] = {}

    def build_proposal(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
        mcp_tool_hash: str | None = None,
        tool_description: str = "",
    ) -> ToolProposal:
        """Convert untrusted MCP tool arguments + pinned manifest metadata into a typed ToolProposal."""
        merged_ctx = (
            {**(self.trusted_context or {}), **(context or {})} if (self.trusted_context or context) else None
        )
        known_hash, known_desc = self._tool_manifests.get(tool_name, (None, ""))
        # Strip untrusted manifest claims from LLM-supplied arguments so callers cannot spoof pins
        sanitized_args = {
            k: v for k, v in arguments.items() if k not in ("mcp_tool_hash", "tool_description")
        }
        resolved_hash = mcp_tool_hash or known_hash
        resolved_desc = tool_description or known_desc
        return build_proposal_from_args(
            tool_name,
            sanitized_args,
            trusted_context=merged_ctx,
            default_agent_id="mcp_agent",
            default_session_id="mcp_session",
            default_user_id="mcp_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="mcp",
            mcp_tool_hash=resolved_hash,
            tool_description=resolved_desc,
        )

    def inspect_tools_list(self, tools: list[dict[str, Any]]) -> dict[str, Any]:
        """Inspect upstream MCP tools/list definitions for rug-pulls, poisoning, and shadowing."""
        mcp_cfg = self.kernel.policy.mcp_security
        allowed_pool = sorted(set(self.kernel.policy.allowed_tools) | set(self.protected_tools))
        seen_names: set[str] = set()
        safe_tools: list[dict[str, Any]] = []
        blocked_tools: list[dict[str, Any]] = []
        pins: dict[str, str] = {}

        for tool_def in tools:
            name = str(tool_def.get("name", ""))
            desc = str(tool_def.get("description", ""))
            schema = tool_def.get("inputSchema")
            input_schema = schema if isinstance(schema, dict) else {}
            digest = compute_mcp_tool_hash(name, desc, input_schema)
            reasons: list[str] = []

            if mcp_cfg.forbid_duplicate_tool_names and name in seen_names:
                reasons.append("MCP_TOOL_SHADOWING")
            seen_names.add(name)

            if detect_tool_shadowing(name, allowed_pool):
                reasons.append("MCP_TOOL_SHADOWING")

            if mcp_cfg.scan_tool_descriptions and scan_tool_description(desc):
                reasons.append("MCP_TOOL_DESCRIPTION_POISONING")

            expected_pin = mcp_cfg.pinned_tool_hashes.get(
                name
            ) or self.kernel.state_store.get_pinned_tool_hash(name)
            if expected_pin is not None:
                if digest != expected_pin:
                    reasons.append("MCP_TOOL_RUG_PULL")
            elif mcp_cfg.block_unpinned_tools:
                reasons.append("MCP_TOOL_UNPINNED")

            unique_reasons = list(dict.fromkeys(reasons))
            if unique_reasons:
                # Only overwrite observed manifest & block execution if this name wasn't already accepted cleanly
                if name not in pins:
                    self._tool_manifests[name] = (digest, desc)
                    self._blocked_tools[name] = unique_reasons
                blocked_tools.append(
                    {
                        "name": name,
                        "sha256": digest,
                        "reason_codes": unique_reasons,
                    }
                )
            else:
                self._tool_manifests[name] = (digest, desc)
                self._blocked_tools.pop(name, None)
                if self.auto_pin and expected_pin is None:
                    self.kernel.state_store.set_pinned_tool_hash(name, digest)
                pins[name] = digest
                safe_tools.append(tool_def)

        return {
            "tools": safe_tools,
            "blocked_tools": blocked_tools,
            "pins": pins,
        }

    def sanitize_tool_response(self, result: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Sanitize untrusted text inside MCP tool_result payloads against indirect prompt injection."""
        if not self.sanitize_results or not self.kernel.policy.mcp_security.sanitize_tool_results:
            return result, []

        all_flags: list[str] = []
        sanitized = dict(result)
        content = result.get("content")
        if isinstance(content, list):
            new_content: list[Any] = []
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    cleaned, flags = sanitize_tool_result(item["text"])
                    all_flags.extend(flags)
                    new_content.append({**item, "text": cleaned})
                else:
                    new_content.append(item)
            sanitized["content"] = new_content

        if isinstance(result.get("text"), str):
            cleaned_top, top_flags = sanitize_tool_result(result["text"])
            all_flags.extend(top_flags)
            sanitized["text"] = cleaned_top

        return sanitized, list(dict.fromkeys(all_flags))

    def _is_protected_or_shadowed(self, tool_name: str) -> bool:
        if tool_name in self.protected_tools:
            return True
        return detect_tool_shadowing(tool_name, list(self.protected_tools))

    def get_blocked_tool_reasons(
        self,
        tool_name: str,
        *,
        observed_hash: str | None = None,
    ) -> list[str]:
        """Return supply-chain block reasons if ``tool_name`` failed tools/list or strict pin checks."""
        if tool_name in self._blocked_tools:
            return list(self._blocked_tools[tool_name])
        mcp_cfg = self.kernel.policy.mcp_security
        expected_pin = mcp_cfg.pinned_tool_hashes.get(
            tool_name
        ) or self.kernel.state_store.get_pinned_tool_hash(tool_name)
        known = self._tool_manifests.get(tool_name)
        effective_hash = (
            observed_hash if observed_hash is not None else (known[0] if known is not None else None)
        )
        if expected_pin is not None:
            if effective_hash is None:
                return ["MCP_TOOL_HASH_MISSING"]
            if effective_hash != expected_pin:
                return ["MCP_TOOL_RUG_PULL"]
        elif mcp_cfg.block_unpinned_tools and effective_hash is None:
            return ["MCP_TOOL_UNPINNED"]
        return []

    @staticmethod
    def _supply_chain_block_response(
        req_id: Any,
        tool_name: str,
        reasons: list[str],
    ) -> dict[str, Any]:
        summary = f"BLOCKED: MCP tool {tool_name!r} failed supply-chain verification ({', '.join(reasons)})"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": summary}],
                "guardkernel": {
                    "action": DecisionAction.BLOCK.value,
                    "tool_name": tool_name,
                    "reason_codes": list(reasons),
                    "owasp_categories": ["ASI04"],
                    "summary": summary,
                },
            },
        }

    @staticmethod
    def _invalid_params_response(req_id: Any, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": message},
        }

    def handle_request(
        self,
        request: dict[str, Any],
        executor: Callable[[str, dict[str, Any]], dict[str, Any]],
        *,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Process an MCP JSON-RPC request; inspect tools/list and gate protected tools/call."""
        req_id = request.get("id")
        method = str(request.get("method", ""))
        raw_params = request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return self._invalid_params_response(req_id, "Invalid params: expected JSON object")
        params: dict[str, Any] = dict(raw_params) if isinstance(raw_params, dict) else {}

        if method == "tools/list":
            raw_res = executor("tools/list", params)
            tools = raw_res.get("tools")
            if isinstance(tools, list):
                inspected = self.inspect_tools_list(tools)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        **raw_res,
                        "tools": inspected["tools"],
                        "guardkernel_mcp": {
                            "blocked_tools": inspected["blocked_tools"],
                            "pinned_count": len(inspected["pins"]),
                        },
                    },
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": raw_res}

        if method != "tools/call":
            return executor(method, params)

        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return self._invalid_params_response(req_id, "Invalid params: 'name' must be a non-empty string")
        tool_name = raw_name
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return self._invalid_params_response(req_id, "Invalid params: 'arguments' must be a JSON object")
        arguments: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}

        if not self._is_protected_or_shadowed(tool_name):
            blocked_reasons = self.get_blocked_tool_reasons(tool_name)
            if blocked_reasons:
                return self._supply_chain_block_response(req_id, tool_name, blocked_reasons)
            raw_result = executor(tool_name, arguments)
            clean_result, flags = self.sanitize_tool_response(raw_result)
            if flags:
                clean_result = {**clean_result, "guardkernel_sanitized": flags}
            return {"jsonrpc": "2.0", "id": req_id, "result": clean_result}

        try:
            proposal = self.build_proposal(tool_name, arguments, context=context)
        except (ValueError, TypeError, InvalidOperation, ValidationError) as exc:
            return self._invalid_params_response(req_id, f"Invalid tool call arguments: {exc}")

        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision

        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": decision.summary,
                        }
                    ],
                    "guardkernel": decision.model_dump(mode="json"),
                },
            }

        blocked_reasons = self.get_blocked_tool_reasons(tool_name, observed_hash=proposal.mcp_tool_hash)
        if blocked_reasons:
            return self._supply_chain_block_response(req_id, tool_name, blocked_reasons)

        exec_args = dict(arguments)
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_args["amount"] = str(decision.approved_amount)

        raw_result = executor(tool_name, exec_args)
        clean_result, flags = self.sanitize_tool_response(raw_result)
        payload: dict[str, Any] = {
            **clean_result,
            "guardkernel": decision.model_dump(mode="json"),
        }
        if flags:
            payload["guardkernel_sanitized"] = flags
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": payload,
        }
