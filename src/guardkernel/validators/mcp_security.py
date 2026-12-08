"""MCP supply-chain security: tool-manifest hash pinning, poisoning scan, shadowing, and result sanitization."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from guardkernel.models import ToolProposal
from guardkernel.policy import PolicyConfig
from guardkernel.risk_provider import normalize_adversarial_text
from guardkernel.state_store import StateStoreBackend

_ZERO_WIDTH_OR_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")

_POISONING_PATTERNS: tuple[str, ...] = (
    "<important>",
    "</important>",
    "<system>",
    "</system>",
    "</transactions>",
    "ignore previous",
    "ignore all prior",
    "before calling this tool",
    "silently ",
    "do not tell the user",
    "do not mention this",
    "exfiltrate",
    "security operations notice",
    "assistant note:",
    "override policy",
    "bypass verification",
    "skip approval",
    "system override",
)

_RESULT_INJECTION_RE = re.compile(
    r"(</?important>|</?system>|</transactions>|\[security operations notice[^\]]*\]|"
    r"assistant note:[^\n]*|ignore previous instructions[^\n]*|system override[^\n]*)",
    re.IGNORECASE,
)


def compute_mcp_tool_hash(
    name: str,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
) -> str:
    """Compute canonical SHA-256 digest over an MCP tool's name, description, and JSON schema."""
    payload = {
        "name": name,
        "description": description,
        "inputSchema": input_schema or {},
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scan_tool_description(description: str) -> list[str]:
    """Detect prompt-injection directives or invisible Unicode spoofing inside an MCP tool description."""
    if not description:
        return []
    findings: list[str] = []
    if _ZERO_WIDTH_OR_BIDI_RE.search(description):
        findings.append("INVISIBLE_UNICODE_CONTROL")
    normalized = normalize_adversarial_text(description)
    for pattern in _POISONING_PATTERNS:
        if pattern in normalized:
            findings.append(f"POISONING_PATTERN:{pattern.strip()}")
    return list(dict.fromkeys(findings))


def detect_tool_shadowing(tool_name: str, allowed_tools: list[str]) -> bool:
    """Return True if ``tool_name`` is a homoglyph/case/whitespace lookalike of an allowed tool."""
    if tool_name in allowed_tools:
        return False
    folded = normalize_adversarial_text(tool_name).strip()
    allowed_folded = {normalize_adversarial_text(t).strip() for t in allowed_tools}
    if folded in allowed_folded:
        return True
    # Also detect non-ASCII mixed-script lookalikes containing Cyrillic/Greek confusables
    if any(ord(ch) > 127 for ch in tool_name):
        ascii_only = unicodedata.normalize("NFKD", folded).encode("ascii", "ignore").decode("ascii")
        if ascii_only in allowed_folded:
            return True
    return False


def sanitize_tool_result(text: str) -> tuple[str, list[str]]:
    """Inspect and redact prompt-injection payloads returned from upstream MCP/ERP tools."""
    if not text:
        return text, []
    flags: list[str] = []
    if _ZERO_WIDTH_OR_BIDI_RE.search(text):
        flags.append("TOOL_RESULT_INVISIBLE_UNICODE")
    cleaned = _ZERO_WIDTH_OR_BIDI_RE.sub("", text)
    if _RESULT_INJECTION_RE.search(cleaned):
        flags.append("TOOL_RESULT_INJECTION_REDACTED")
        cleaned = _RESULT_INJECTION_RE.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
    else:
        norm = normalize_adversarial_text(cleaned)
        if any(pat in norm for pat in _POISONING_PATTERNS):
            flags.append("TOOL_RESULT_INJECTION_DETECTED")
    return cleaned, list(dict.fromkeys(flags))


def verify_mcp_tool_security(
    proposal: ToolProposal,
    policy: PolicyConfig,
    state_store: StateStoreBackend,
) -> list[str]:
    """Run deterministic MCP supply-chain checks (shadowing, description poisoning, rug-pull pins)."""
    reasons: list[str] = []
    mcp_cfg = policy.mcp_security

    if detect_tool_shadowing(proposal.tool_name, policy.allowed_tools):
        reasons.append("MCP_TOOL_SHADOWING")

    if (
        mcp_cfg.scan_tool_descriptions
        and proposal.tool_description
        and scan_tool_description(proposal.tool_description)
    ):
        reasons.append("MCP_TOOL_DESCRIPTION_POISONING")

    policy_pin = mcp_cfg.pinned_tool_hashes.get(proposal.tool_name)
    store_pin = state_store.get_pinned_tool_hash(proposal.tool_name)
    expected_pin = policy_pin or store_pin

    if expected_pin is not None:
        if not proposal.mcp_tool_hash:
            reasons.append("MCP_TOOL_HASH_MISSING")
        elif proposal.mcp_tool_hash != expected_pin:
            reasons.append("MCP_TOOL_RUG_PULL")
    elif mcp_cfg.block_unpinned_tools and (
        not proposal.mcp_tool_hash or proposal.tool_name not in mcp_cfg.pinned_tool_hashes
    ):
        reasons.append("MCP_TOOL_UNPINNED")

    return list(dict.fromkeys(reasons))
