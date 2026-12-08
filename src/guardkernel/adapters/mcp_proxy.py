"""Native MCP stdio subprocess proxy and Streamable-HTTP ASGI firewall (zero external deps)."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Awaitable, Callable
from decimal import InvalidOperation
from typing import Any, TextIO

from pydantic import ValidationError

from guardkernel.adapters.decorator import IdempotencyMode
from guardkernel.adapters.mcp_middleware import MCPFinancialGuardMiddleware
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, GateDecision


def _normalize_mcp_path(path: str) -> str:
    stripped = path.rstrip("/")
    return stripped if stripped else "/"


class MCPStdioGuardProxy:
    """Line-delimited JSON-RPC 2.0 MCP stdio security proxy wrapping any upstream MCP server."""

    def __init__(
        self,
        middleware: MCPFinancialGuardMiddleware,
        *,
        upstream_write: Callable[[str], None],
        upstream_read: Callable[[], str],
    ) -> None:
        self.middleware = middleware
        self._upstream_write = upstream_write
        self._upstream_read = upstream_read

    def _forward_to_upstream(self, raw_request: dict[str, Any]) -> dict[str, Any]:
        self._upstream_write(json.dumps(raw_request, separators=(",", ":")) + "\n")
        raw_line = self._upstream_read()
        if not raw_line:
            return {
                "jsonrpc": "2.0",
                "id": raw_request.get("id"),
                "error": {"code": -32000, "message": "Upstream MCP server closed stdout"},
            }
        parsed = json.loads(raw_line)
        if not isinstance(parsed, dict):
            return {
                "jsonrpc": "2.0",
                "id": raw_request.get("id"),
                "error": {"code": -32603, "message": "Invalid upstream JSON-RPC response"},
            }
        return parsed

    def process_line(self, line: str) -> str | None:
        """Process one newline-delimited JSON-RPC request line; returns response line or None."""
        stripped = line.strip()
        if not stripped:
            return None
        try:
            request = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            return json.dumps(err, separators=(",", ":"))

        if not isinstance(request, dict):
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: JSON-RPC payload must be object"},
            }
            return json.dumps(err, separators=(",", ":"))

        is_notification = "id" not in request
        method = str(request.get("method", ""))

        # Never blindly forward notification-shaped tools/call frames without kernel gating!
        if is_notification and method != "tools/call":
            self._upstream_write(json.dumps(request, separators=(",", ":")) + "\n")
            return None

        def _executor(exec_method_or_tool: str, exec_args: dict[str, Any]) -> dict[str, Any]:
            if method == "tools/call":
                raw_params = request.get("params")
                base_params = dict(raw_params) if isinstance(raw_params, dict) else {}
                forwarded = {
                    **request,
                    "params": {
                        **base_params,
                        "name": exec_method_or_tool,
                        "arguments": exec_args,
                    },
                }
            else:
                forwarded = request
            if is_notification:
                self._upstream_write(json.dumps(forwarded, separators=(",", ":")) + "\n")
                return {}
            upstream_resp = self._forward_to_upstream(forwarded)
            if method in ("tools/call", "tools/list"):
                res = upstream_resp.get("result")
                if isinstance(res, dict):
                    return res
                return {"isError": True, "error": upstream_resp.get("error", {})}
            return upstream_resp

        response = self.middleware.handle_request(request, _executor)
        if is_notification:
            return None
        return json.dumps(response, separators=(",", ":"), default=str)

    def serve_streams(self, stdin: TextIO, stdout: TextIO) -> int:
        """Read JSON-RPC lines from ``stdin`` until EOF and emit guarded responses to ``stdout``."""
        for line in stdin:
            out = self.process_line(line)
            if out is not None:
                stdout.write(out + "\n")
                stdout.flush()
        return 0


def run_stdio_proxy(
    command: list[str],
    *,
    kernel: FinancialRiskKernel,
    auto_pin: bool = True,
    sanitize_results: bool = True,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    protected_tools: set[str] | frozenset[str] | None = None,
    idempotency_mode: IdempotencyMode = "strict",
) -> int:
    """Spawn an upstream MCP stdio server and guard every tools/list and tools/call message."""
    if not command:
        raise ValueError("command must contain at least one executable argument")

    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    middleware = MCPFinancialGuardMiddleware(
        kernel,
        protected_tools=protected_tools,
        idempotency_mode=idempotency_mode,
        auto_pin=auto_pin,
        sanitize_results=sanitize_results,
    )

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
        shell=False,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:

        def _write(line: str) -> None:
            assert proc.stdin is not None
            proc.stdin.write(line)
            proc.stdin.flush()

        def _read() -> str:
            assert proc.stdout is not None
            return proc.stdout.readline()

        proxy = MCPStdioGuardProxy(
            middleware,
            upstream_write=_write,
            upstream_read=_read,
        )
        proxy.serve_streams(in_stream, out_stream)
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    return 0


class MCPHTTPGuardMiddleware:
    """Streamable-HTTP ASGI middleware guarding JSON-RPC 2.0 POST requests to an MCP endpoint."""

    def __init__(
        self,
        app: Callable[
            [
                dict[str, Any],
                Callable[[], Awaitable[dict[str, Any]]],
                Callable[[dict[str, Any]], Awaitable[None]],
            ],
            Awaitable[None],
        ]
        | None,
        middleware: MCPFinancialGuardMiddleware,
        *,
        mcp_path: str = "/mcp",
        max_body_bytes: int = 65_536,
        upstream_executor: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.app = app
        self.middleware = middleware
        self.mcp_path = _normalize_mcp_path(mcp_path)
        self.max_body_bytes = int(max_body_bytes)
        self.upstream_executor = upstream_executor

    @staticmethod
    async def _send_json(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status: int,
        payload: dict[str, Any],
    ) -> None:
        body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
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
        if (
            scope.get("type") != "http"
            or scope.get("method", "").upper() != "POST"
            or _normalize_mcp_path(str(scope.get("path", ""))) != self.mcp_path
        ):
            if self.app is not None:
                await self.app(scope, receive, send)
            else:
                await self._send_json(send, 404, {"error": "Not Found"})
            return

        raw_body = await self._read_bounded_body(receive)
        if raw_body is None:
            await self._send_json(
                send,
                413,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32001, "message": "Request body too large"},
                },
            )
            return

        try:
            rpc_request = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            await self._send_json(
                send,
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
            )
            return

        if not isinstance(rpc_request, dict):
            await self._send_json(
                send,
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid JSON-RPC request"},
                },
            )
            return

        if self.upstream_executor is not None:
            response = self.middleware.handle_request(rpc_request, self.upstream_executor)
            await self._send_json(send, 200, response)
            return

        # Proxy mode wrapping downstream ASGI app: validate params, gate tools/call, and filter responses
        req_id = rpc_request.get("id")
        method = str(rpc_request.get("method", ""))
        raw_params = rpc_request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            await self._send_json(
                send,
                200,
                self.middleware._invalid_params_response(req_id, "Invalid params: expected JSON object"),
            )
            return
        params: dict[str, Any] = dict(raw_params) if isinstance(raw_params, dict) else {}
        decision: GateDecision | None = None

        if method == "tools/call":
            raw_name = params.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                await self._send_json(
                    send,
                    200,
                    self.middleware._invalid_params_response(
                        req_id, "Invalid params: 'name' must be a non-empty string"
                    ),
                )
                return
            tool_name = raw_name
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                await self._send_json(
                    send,
                    200,
                    self.middleware._invalid_params_response(
                        req_id, "Invalid params: 'arguments' must be a JSON object"
                    ),
                )
                return
            arguments: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}

            if not self.middleware._is_protected_or_shadowed(tool_name):
                blocked_reasons = self.middleware.get_blocked_tool_reasons(tool_name)
                if blocked_reasons:
                    await self._send_json(
                        send,
                        200,
                        self.middleware._supply_chain_block_response(req_id, tool_name, blocked_reasons),
                    )
                    return
            else:
                try:
                    proposal = self.middleware.build_proposal(tool_name, arguments)
                except (ValueError, TypeError, InvalidOperation, ValidationError) as exc:
                    await self._send_json(
                        send,
                        200,
                        self.middleware._invalid_params_response(
                            req_id, f"Invalid tool call arguments: {exc}"
                        ),
                    )
                    return
                decision = self.middleware.kernel.evaluate(proposal)
                self.middleware.last_decision = decision
                if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
                    await self._send_json(
                        send,
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": decision.summary}],
                                "guardkernel": decision.model_dump(mode="json"),
                            },
                        },
                    )
                    return
                blocked_reasons = self.middleware.get_blocked_tool_reasons(
                    tool_name, observed_hash=proposal.mcp_tool_hash
                )
                if blocked_reasons:
                    await self._send_json(
                        send,
                        200,
                        self.middleware._supply_chain_block_response(req_id, tool_name, blocked_reasons),
                    )
                    return
                if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
                    arguments["amount"] = str(decision.approved_amount)
                    rpc_request = {**rpc_request, "params": {**params, "arguments": arguments}}
                    raw_body = json.dumps(rpc_request, separators=(",", ":")).encode("utf-8")

        assert self.app is not None
        sent_once = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal sent_once
            if not sent_once:
                sent_once = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        if method not in ("tools/list", "tools/call"):
            await self.app(scope, _replay_receive, send)
            return

        response_start: dict[str, Any] | None = None
        response_chunks: list[bytes] = []

        async def _intercept_send(message: dict[str, Any]) -> None:
            nonlocal response_start
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                response_start = message
                return
            if msg_type != "http.response.body":
                await send(message)
                return

            chunk = message.get("body", b"")
            if chunk:
                response_chunks.append(chunk)
            if message.get("more_body", False):
                return

            full_body = b"".join(response_chunks)
            full_body = self._transform_proxy_response(method, full_body, decision)
            if response_start is not None:
                hdrs = [
                    (k, v) for k, v in response_start.get("headers", []) if k.lower() != b"content-length"
                ]
                hdrs.append((b"content-length", str(len(full_body)).encode("ascii")))
                await send({**response_start, "headers": hdrs})
            await send({"type": "http.response.body", "body": full_body, "more_body": False})

        await self.app(scope, _replay_receive, _intercept_send)

    def _transform_proxy_response(
        self,
        method: str,
        raw_body: bytes,
        decision: GateDecision | None,
    ) -> bytes:
        """Apply tools/list pinning/filtering and tools/call result sanitization to proxied JSON-RPC bodies."""
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return raw_body
        if not isinstance(parsed, dict) or not isinstance(parsed.get("result"), dict):
            return raw_body
        res: dict[str, Any] = parsed["result"]

        if method == "tools/list":
            tools = res.get("tools")
            if not isinstance(tools, list):
                return raw_body
            inspected = self.middleware.inspect_tools_list(tools)
            parsed = {
                **parsed,
                "result": {
                    **res,
                    "tools": inspected["tools"],
                    "guardkernel_mcp": {
                        "blocked_tools": inspected["blocked_tools"],
                        "pinned_count": len(inspected["pins"]),
                    },
                },
            }
            return json.dumps(parsed, separators=(",", ":"), default=str).encode("utf-8")

        clean_res, flags = self.middleware.sanitize_tool_response(res)
        updated_res: dict[str, Any] = dict(clean_res)
        if decision is not None:
            updated_res["guardkernel"] = decision.model_dump(mode="json")
        if flags:
            updated_res["guardkernel_sanitized"] = flags
        parsed = {**parsed, "result": updated_res}
        return json.dumps(parsed, separators=(",", ":"), default=str).encode("utf-8")
