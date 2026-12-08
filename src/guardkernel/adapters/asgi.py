"""Framework-agnostic ASGI 3.0 & FastAPI middleware enforcing FinancialRiskKernel with RFC 7807 responses."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from decimal import InvalidOperation
from typing import Any

from pydantic import ValidationError

from guardkernel.adapters.decorator import (
    GuardBlockedError,
    GuardHoldError,
    IdempotencyMode,
    build_proposal_from_args,
)
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, GateDecision

ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]

_SAFE_PROTOCOL_HEADERS: dict[str, str] = {
    "x-idempotency-key": "idempotency_key",
    "x-approval-token": "approval_token",
}

_IDENTITY_HEADERS: dict[str, str] = {
    "x-agent-id": "agent_id",
    "x-agent-role": "agent_role",
    "x-session-id": "session_id",
    "x-user-id": "user_id",
    "x-tenant-id": "tenant_id",
    "x-parent-trace-id": "parent_trace_id",
    "x-verification-level": "verification_level",
}


def _normalize_route_path(path: str) -> str:
    stripped = path.rstrip("/")
    return stripped if stripped else "/"


def format_rfc7807_problem(
    decision: GateDecision,
    *,
    instance: str = "",
) -> tuple[int, dict[str, Any]]:
    """Build an RFC 7807 Problem Details JSON payload (HTTP 403 on BLOCK, HTTP 202 on HOLD)."""
    if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
        return (
            202,
            {
                "type": "https://riskernel.com/problems/guardkernel-approval-required",
                "title": "Human Dual-Control Approval Required",
                "status": 202,
                "detail": decision.summary,
                "instance": instance,
                "decision_id": decision.decision_id,
                "proposal_id": decision.proposal_id,
                "action": decision.action.value,
                "approval_challenge_hash": decision.approval_challenge_hash,
                "policy_hash": decision.policy_hash,
                "reason_codes": decision.reason_codes,
                "owasp_categories": decision.owasp_categories,
            },
        )
    return (
        403,
        {
            "type": "https://riskernel.com/problems/guardkernel-blocked",
            "title": "Financial Tool Call Blocked by Risk Kernel",
            "status": 403,
            "detail": decision.summary,
            "instance": instance,
            "decision_id": decision.decision_id,
            "proposal_id": decision.proposal_id,
            "action": decision.action.value,
            "policy_hash": decision.policy_hash,
            "reason_codes": decision.reason_codes,
            "owasp_categories": decision.owasp_categories,
        },
    )


def _headers_to_trusted_context(
    headers: dict[str, str],
    *,
    trust_identity_headers: bool = False,
) -> dict[str, Any]:
    ctx: dict[str, Any] = {}
    allowed_map = (
        {**_SAFE_PROTOCOL_HEADERS, **_IDENTITY_HEADERS} if trust_identity_headers else _SAFE_PROTOCOL_HEADERS
    )
    for raw_k, raw_v in headers.items():
        mapped = allowed_map.get(raw_k.lower())
        if mapped and raw_v.strip():
            ctx[mapped] = raw_v.strip()
    return ctx


def guard_asgi_request(
    kernel: FinancialRiskKernel,
    *,
    tool_name: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    instance: str = "",
    idempotency_mode: IdempotencyMode = "strict",
    trust_identity_headers: bool = False,
    trusted_context: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any], GateDecision]:
    """Evaluate a JSON API/webhook payload through FinancialRiskKernel.

    Identity headers (``X-Agent-Role``, ``X-User-Id``, ``X-Tenant-Id``, ``X-Verification-Level``)
    are ignored unless ``trust_identity_headers=True`` (opt-in behind an authenticating gateway).

    Returns ``(http_status, body_or_repaired_payload, decision)``:
      - ``200`` for ``ALLOW`` / ``BOUNDED_REPAIR`` (with clamped amount in payload)
      - ``202`` RFC 7807 Problem Details for ``HOLD_FOR_APPROVAL`` (includes ``approval_challenge_hash``)
      - ``403`` RFC 7807 Problem Details for ``BLOCK``
    """
    header_ctx = _headers_to_trusted_context(headers or {}, trust_identity_headers=trust_identity_headers)
    merged_ctx = {**header_ctx, **(trusted_context or {})}
    proposal = build_proposal_from_args(
        tool_name,
        payload,
        trusted_context=merged_ctx or None,
        default_agent_id="http_agent",
        default_session_id="http_session",
        default_user_id="http_user",
        idempotency_mode=idempotency_mode,
        idempotency_prefix="http",
    )
    decision = kernel.evaluate(proposal)

    if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
        status, problem = format_rfc7807_problem(decision, instance=instance)
        return status, problem, decision

    out_payload = dict(payload)
    if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
        out_payload["amount"] = str(decision.approved_amount)
    return 200, out_payload, decision


class FastAPIFinancialGuardMiddleware:
    """Pure ASGI 3.0 middleware guarding JSON payment routes in FastAPI / Starlette apps."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        kernel: FinancialRiskKernel,
        route_to_tool: dict[str, str],
        max_body_bytes: int = 65_536,
        idempotency_mode: IdempotencyMode = "strict",
        trust_identity_headers: bool = False,
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.app = app
        self.kernel = kernel
        self.route_to_tool = {_normalize_route_path(k): v for k, v in route_to_tool.items()}
        self.max_body_bytes = int(max_body_bytes)
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.trust_identity_headers = trust_identity_headers
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    @staticmethod
    async def _send_problem(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status: int,
        problem: dict[str, Any],
    ) -> None:
        body = json.dumps(problem, separators=(",", ":"), default=str).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/problem+json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _read_bounded_body(self, receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes | None:
        buf = bytearray()
        while True:
            event = await receive()
            chunk = event.get("body", b"")
            if chunk:
                buf.extend(chunk)
                if len(buf) > self.max_body_bytes:
                    return None
            if not event.get("more_body", False):
                break
        return bytes(buf)

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        tool_name = self.route_to_tool.get(_normalize_route_path(path))
        if tool_name is None:
            await self.app(scope, receive, send)
            return

        raw_body = await self._read_bounded_body(receive)
        if raw_body is None:
            await self._send_problem(
                send,
                413,
                {
                    "type": "https://riskernel.com/problems/payload-too-large",
                    "title": "Payload Too Large",
                    "status": 413,
                    "detail": f"Request body exceeds {self.max_body_bytes} bytes limit",
                    "instance": path,
                },
            )
            return

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            await self._send_problem(
                send,
                400,
                {
                    "type": "https://riskernel.com/problems/invalid-json",
                    "title": "Invalid JSON Request Body",
                    "status": 400,
                    "detail": str(exc),
                    "instance": path,
                },
            )
            return

        if not isinstance(payload, dict):
            await self._send_problem(
                send,
                400,
                {
                    "type": "https://riskernel.com/problems/invalid-json",
                    "title": "JSON Object Required",
                    "status": 400,
                    "detail": "Request body must decode to a JSON object",
                    "instance": path,
                },
            )
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        try:
            status, result_body, decision = guard_asgi_request(
                self.kernel,
                tool_name=tool_name,
                payload=payload,
                headers=headers,
                instance=path,
                idempotency_mode=self.idempotency_mode,
                trust_identity_headers=self.trust_identity_headers,
                trusted_context=self.trusted_context,
            )
        except (ValueError, TypeError, InvalidOperation, ValidationError) as exc:
            await self._send_problem(
                send,
                422,
                {
                    "type": "https://riskernel.com/problems/invalid-proposal-payload",
                    "title": "Unprocessable Financial Tool Payload",
                    "status": 422,
                    "detail": str(exc),
                    "instance": path,
                },
            )
            return
        self.last_decision = decision

        if status != 200:
            await self._send_problem(send, status, result_body)
            return

        forwarded_bytes = (
            json.dumps(result_body, separators=(",", ":")).encode("utf-8")
            if decision.action == DecisionAction.BOUNDED_REPAIR
            else raw_body
        )
        body_sent = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": forwarded_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                hdrs = list(message.get("headers", []))
                hdrs.append((b"x-guardkernel-action", decision.action.value.encode("ascii")))
                hdrs.append((b"x-guardkernel-decision-id", decision.decision_id.encode("ascii")))
                message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, _replay_receive, _send_with_headers)


def require_financial_guard(
    kernel: FinancialRiskKernel,
    *,
    tool_name: str,
    idempotency_mode: IdempotencyMode = "strict",
    raise_on_block: bool = True,
    trust_identity_headers: bool = False,
    trusted_context: dict[str, Any] | None = None,
) -> Callable[[dict[str, Any], dict[str, str] | None], GateDecision]:
    """Dependency factory returning a callable that guards a parsed route payload."""

    def _dependency(payload: dict[str, Any], headers: dict[str, str] | None = None) -> GateDecision:
        _, _, decision = guard_asgi_request(
            kernel,
            tool_name=tool_name,
            payload=payload,
            headers=headers,
            idempotency_mode=idempotency_mode,
            trust_identity_headers=trust_identity_headers,
            trusted_context=trusted_context,
        )
        if raise_on_block:
            if decision.action == DecisionAction.BLOCK:
                raise GuardBlockedError(decision)
            if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
                raise GuardHoldError(decision)
        return decision

    return _dependency
