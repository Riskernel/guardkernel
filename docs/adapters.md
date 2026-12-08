# Production Adapters

All adapters live under `guardkernel.adapters` and use lazy optional imports / duck typing so core installation stays dependency-light.

## Strict Idempotency Discipline

Every adapter defaults to `idempotency_mode="strict"` (omitted `idempotency_key` stays `None` so the kernel blocks fail-closed when `require_idempotency_key: true`). Pass `idempotency_mode="deterministic_hash"` when you want identical retry payloads to hash to the same key and trigger `IDEMPOTENCY_REPLAY`. Random UUID fabrication is never used.

## Available Adapters

- **`@guard_financial_tool`:** Sync and `async def` Python decorator with `BOUNDED_REPAIR` clamping, `SHADOW` support, and `GuardBlockedError` / `GuardHoldError`.
- **`MCPFinancialGuardMiddleware` & `MCPStdioGuardProxy` / `MCPHTTPGuardMiddleware`:** Intercepts `tools/list` (SHA-256 rug-pull pinning + poisoning/shadowing scan), `tools/call`, and `tool_result` sanitization.
- **`OpenAIToolGuard` & `AnthropicToolGuard`:** Chat Completions, Responses API, OpenAI Agents SDK pre-tool hook, and Anthropic `tool_use` blocks.
- **`LangChainToolGuard` & `LangGraphGuardNode`:** Duck-typed LangChain tool wrapper and LangGraph node emitting structured HITL interrupt payloads carrying `approval_challenge_hash`.
- **`wrap_pydantic_ai_tool` & `CrewAIGuardHook`:** Drop-in wrappers for PydanticAI and CrewAI financial tools.
- **`FastAPIFinancialGuardMiddleware`:** ASGI middleware enforcing body-size limits, trailing-slash normalization, opt-in identity headers (`trust_identity_headers=False` by default), and RFC 7807 Problem Details (`422` on malformed payloads, `403` on `BLOCK`, `202` with `approval_challenge_hash` on `HOLD_FOR_APPROVAL`).
- **`StripeFinancialGuard`:** Converts Stripe integer minor units (cents) into exact `Decimal` amounts, validates Stripe Shared Payment Token (SPT) mandates, and rejects reserved/forbidden keys in `extra_stripe_params` before invoking `refunds.create`, `payouts.create`, or `transfers.create`.
