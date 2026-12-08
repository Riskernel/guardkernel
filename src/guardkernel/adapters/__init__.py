"""Framework-agnostic production adapters: decorators, LLM tools, MCP firewall/proxy, frameworks, ASGI, Stripe."""

from guardkernel.adapters.asgi import (
    FastAPIFinancialGuardMiddleware,
    format_rfc7807_problem,
    guard_asgi_request,
    require_financial_guard,
)
from guardkernel.adapters.decorator import (
    GuardBlockedError,
    GuardHoldError,
    IdempotencyMode,
    build_proposal_from_args,
    derive_deterministic_idempotency_key,
    guard_financial_tool,
)
from guardkernel.adapters.frameworks import (
    CrewAIGuardHook,
    LangChainToolGuard,
    LangGraphGuardNode,
    wrap_pydantic_ai_tool,
)
from guardkernel.adapters.llm_tools import AnthropicToolGuard, OpenAIToolGuard
from guardkernel.adapters.mcp_middleware import (
    DEFAULT_PROTECTED_TOOLS,
    MCPFinancialGuardMiddleware,
)
from guardkernel.adapters.mcp_proxy import (
    MCPHTTPGuardMiddleware,
    MCPStdioGuardProxy,
    run_stdio_proxy,
)
from guardkernel.adapters.stripe_guard import (
    StripeFinancialGuard,
    decimal_to_minor_units,
    minor_units_to_decimal,
)

__all__ = [
    "DEFAULT_PROTECTED_TOOLS",
    "AnthropicToolGuard",
    "CrewAIGuardHook",
    "FastAPIFinancialGuardMiddleware",
    "GuardBlockedError",
    "GuardHoldError",
    "IdempotencyMode",
    "LangChainToolGuard",
    "LangGraphGuardNode",
    "MCPFinancialGuardMiddleware",
    "MCPHTTPGuardMiddleware",
    "MCPStdioGuardProxy",
    "OpenAIToolGuard",
    "StripeFinancialGuard",
    "build_proposal_from_args",
    "decimal_to_minor_units",
    "derive_deterministic_idempotency_key",
    "format_rfc7807_problem",
    "guard_asgi_request",
    "guard_financial_tool",
    "minor_units_to_decimal",
    "require_financial_guard",
    "run_stdio_proxy",
    "wrap_pydantic_ai_tool",
]
