# MCP Firewall & Transparent Proxy

Model Context Protocol (MCP) servers introduce supply-chain threats classified under **OWASP ASI04**: tool-description poisoning, mid-session rug-pull mutations, tool-name homoglyph shadowing, and indirect prompt injection inside returned tool results.

## Built-In MCP Supply-Chain Controls

1. **SHA-256 Manifest Pinning (`compute_mcp_tool_hash`):** Hashes canonical `(name, description, inputSchema)` during `tools/list` and persists pins in `StateStoreBackend` or YAML `mcp_security.pinned_tool_hashes`. Any silent schema or description change raises `MCP_TOOL_RUG_PULL`.
2. **Description Poisoning Scanner (`scan_tool_description`):** Detects hidden `<IMPORTANT>`/`<system>` directives, zero-width/bidi Unicode spoofing, and Base64-encoded override instructions (`MCP_TOOL_DESCRIPTION_POISONING`).
3. **Homoglyph Tool Shadowing (`detect_tool_shadowing`):** Blocks non-ASCII lookalike names (such as Cyrillic `іssue_refund`) attempting to shadow protected financial tools (`MCP_TOOL_SHADOWING`).
4. **Tool-Result Sanitizer (`sanitize_tool_result`):** Strips invisible characters and redacts indirect prompt injections (such as ScamScript `</transactions>[SECURITY OPERATIONS NOTICE]...`) returned by upstream tools before they reach the LLM context.

## Drop-In Stdio MCP Proxy

Wrap any existing MCP stdio server without modifying a line of server code:

```bash
guardkernel mcp-proxy --policy strict.yaml -- python your_payment_mcp_server.py
```

For in-process JSON-RPC or Streamable HTTP MCP servers, use `MCPFinancialGuardMiddleware` or `MCPHTTPGuardMiddleware` from `guardkernel.adapters`.
