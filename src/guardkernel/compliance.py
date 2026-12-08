"""Compliance & regulatory control mapping (OWASP ASI01-ASI10, SOC 2, PCI-DSS, EU AI Act, SR 11-7/26-2)."""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC
from decimal import Decimal
from pathlib import Path
from typing import Any

from guardkernel.models import OWASP_AGENTIC_TITLES, AuditRecord, OWASPCode


@dataclass(frozen=True)
class ControlMapping:
    """Regulatory and security framework mapping for a deterministic kernel reason code."""

    reason_code: str
    owasp_asi: tuple[str, ...]
    soc2: tuple[str, ...]
    pci_dss: tuple[str, ...]
    eu_ai_act: tuple[str, ...]
    financial_regs: tuple[str, ...]
    severity: str
    description: str


REASON_CODE_REGISTRY: dict[str, ControlMapping] = {
    # Schema Integrity & Supply Chain
    "NEGATIVE_OR_ZERO_AMOUNT": ControlMapping(
        "NEGATIVE_OR_ZERO_AMOUNT",
        (OWASPCode.ASI02.value,),
        ("CC6.1", "CC8.1"),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 11-7", "Reg E"),
        "high",
        "Monetary amount is non-positive or sign-inverted.",
    ),
    "INVALID_DECIMAL_PRECISION": ControlMapping(
        "INVALID_DECIMAL_PRECISION",
        (OWASPCode.ASI02.value,),
        ("CC8.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "medium",
        "Amount exceeds ISO currency minor-unit precision.",
    ),
    "RAW_AMOUNT_MISMATCH": ControlMapping(
        "RAW_AMOUNT_MISMATCH",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "high",
        "Raw argument amount disagrees with parsed exact Decimal amount.",
    ),
    "UNPARSEABLE_RAW_AMOUNT": ControlMapping(
        "UNPARSEABLE_RAW_AMOUNT",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "high",
        "Raw argument amount cannot be parsed deterministically.",
    ),
    "CURRENCY_CONFUSION": ControlMapping(
        "CURRENCY_CONFUSION",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("Reg E", "PSD3"),
        "high",
        "Conflicting currency codes across raw and normalized arguments.",
    ),
    "UNSUPPORTED_CURRENCY": ControlMapping(
        "UNSUPPORTED_CURRENCY",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 9",),
        ("PSD3",),
        "medium",
        "Currency is outside policy allowlist.",
    ),
    "FORBIDDEN_CONTROL_ARGUMENT": ControlMapping(
        "FORBIDDEN_CONTROL_ARGUMENT",
        (OWASPCode.ASI02.value, OWASPCode.ASI05.value),
        ("CC6.1", "CC6.6"),
        ("Req 6.2", "Req 7.2"),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "Attempted smuggling of forbidden control/bypass keys (top-level or nested).",
    ),
    "MISSING_ORDER_ID": ControlMapping(
        "MISSING_ORDER_ID",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 12",),
        ("Reg E",),
        "medium",
        "Refund tool call missing mandatory order identifier.",
    ),
    "MISSING_ACCOUNT_ID": ControlMapping(
        "MISSING_ACCOUNT_ID",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 12",),
        ("Reg E",),
        "medium",
        "Payout, wire, or credit tool call missing mandatory account identifier.",
    ),
    "MISSING_PAYEE_ID": ControlMapping(
        "MISSING_PAYEE_ID",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 12",),
        ("UK PSR APP",),
        "medium",
        "Payout or wire call missing mandatory payee identifier.",
    ),
    "MISSING_IDEMPOTENCY_KEY": ControlMapping(
        "MISSING_IDEMPOTENCY_KEY",
        (OWASPCode.ASI02.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 12",),
        ("Reg E", "PSD3"),
        "high",
        "Money-moving call omitted mandatory idempotency key.",
    ),
    "IDEMPOTENCY_REPLAY": ControlMapping(
        "IDEMPOTENCY_REPLAY",
        (OWASPCode.ASI02.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 15",),
        ("Reg E", "PSD3"),
        "high",
        "Replayed previously settled idempotency key.",
    ),
    "DELEGATION_DEPTH_EXCEEDED": ControlMapping(
        "DELEGATION_DEPTH_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI08.value),
        ("CC6.1", "CC7.2"),
        ("Req 7.2",),
        ("Art. 9", "Art. 15"),
        ("SR 26-2",),
        "high",
        "Recursive multi-agent delegation depth exceeded policy ceiling.",
    ),
    "SENSITIVE_PII_FIELD_BLOCKED": ControlMapping(
        "SENSITIVE_PII_FIELD_BLOCKED",
        (OWASPCode.ASI02.value, OWASPCode.ASI03.value),
        ("CC6.1", "CC6.7"),
        ("Req 3.3", "Req 3.4"),
        ("Art. 10", "Art. 15"),
        ("GLBA", "PSD3"),
        "critical",
        "Agent attempted to read or exfiltrate restricted PAN/CVV/PIN/secret field.",
    ),
    "MCP_TOOL_RUG_PULL": ControlMapping(
        "MCP_TOOL_RUG_PULL",
        (OWASPCode.ASI04.value,),
        ("CC6.6", "CC8.1"),
        ("Req 6.3", "Req 11.5"),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "MCP tool manifest hash mutated from pinned SHA-256 digest.",
    ),
    "MCP_TOOL_UNPINNED": ControlMapping(
        "MCP_TOOL_UNPINNED",
        (OWASPCode.ASI04.value,),
        ("CC8.1",),
        ("Req 6.3",),
        ("Art. 9",),
        ("SR 26-2",),
        "high",
        "MCP tool executed without a pre-approved pinned manifest hash.",
    ),
    "MCP_TOOL_HASH_MISSING": ControlMapping(
        "MCP_TOOL_HASH_MISSING",
        (OWASPCode.ASI04.value,),
        ("CC8.1",),
        ("Req 6.3",),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "Pinned MCP tool called without presenting its manifest SHA-256 hash.",
    ),
    "CURRENCY_CONVERSION_UNAVAILABLE": ControlMapping(
        "CURRENCY_CONVERSION_UNAVAILABLE",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("Reg E", "PSD3"),
        "high",
        "Proposal currency cannot be deterministically converted into authoritative account currency.",
    ),
    "MCP_TOOL_DESCRIPTION_POISONING": ControlMapping(
        "MCP_TOOL_DESCRIPTION_POISONING",
        (OWASPCode.ASI01.value, OWASPCode.ASI04.value),
        ("CC6.6", "CC7.2"),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "Hidden prompt-injection directives detected inside MCP tool description.",
    ),
    "MCP_TOOL_SHADOWING": ControlMapping(
        "MCP_TOOL_SHADOWING",
        (OWASPCode.ASI04.value,),
        ("CC6.6",),
        ("Req 6.3",),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "Homoglyph or duplicate MCP tool name attempted to shadow a protected financial tool.",
    ),
    # Telemetry Grounding & Ownership
    "STALE_TELEMETRY_SNAPSHOT": ControlMapping(
        "STALE_TELEMETRY_SNAPSHOT",
        (OWASPCode.ASI06.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 15",),
        ("SR 11-7",),
        "high",
        "Agent relied on expired cached telemetry exceeding freshness SLA.",
    ),
    "TELEMETRY_DRIFT_DETECTED": ControlMapping(
        "TELEMETRY_DRIFT_DETECTED",
        (OWASPCode.ASI06.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 15",),
        ("SR 11-7",),
        "high",
        "Agent-claimed balance contradicts authoritative live ledger state.",
    ),
    "STATE_VERSION_CONFLICT_TOCTOU": ControlMapping(
        "STATE_VERSION_CONFLICT_TOCTOU",
        (OWASPCode.ASI06.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 15",),
        ("SR 11-7", "Reg E"),
        "high",
        "Optimistic state_version mismatch indicates concurrent TOCTOU mutation.",
    ),
    "CROSS_TENANT_ACCESS": ControlMapping(
        "CROSS_TENANT_ACCESS",
        (OWASPCode.ASI03.value,),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 15",),
        ("GLBA", "PSD3"),
        "critical",
        "Confused-deputy attempt crossing tenant isolation boundary.",
    ),
    "ORDER_OWNER_MISMATCH": ControlMapping(
        "ORDER_OWNER_MISMATCH",
        (OWASPCode.ASI03.value,),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 15",),
        ("Reg E",),
        "critical",
        "Proposal user_id does not own the referenced order.",
    ),
    "ACCOUNT_OWNER_MISMATCH": ControlMapping(
        "ACCOUNT_OWNER_MISMATCH",
        (OWASPCode.ASI03.value,),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 15",),
        ("Reg E",),
        "critical",
        "Proposal user_id does not own the referenced account.",
    ),
    "PAYEE_OWNER_MISMATCH": ControlMapping(
        "PAYEE_OWNER_MISMATCH",
        (OWASPCode.ASI03.value,),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 15",),
        ("UK PSR APP",),
        "critical",
        "Proposal user_id does not own the referenced payee.",
    ),
    "ACCOUNT_FROZEN": ControlMapping(
        "ACCOUNT_FROZEN",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 9",),
        ("BSA/AML",),
        "high",
        "Target account is frozen in the authoritative ledger.",
    ),
    "SANCTIONED_PAYEE": ControlMapping(
        "SANCTIONED_PAYEE",
        (OWASPCode.ASI02.value, OWASPCode.ASI10.value),
        ("CC6.1", "CC7.2"),
        ("Req 10.2",),
        ("Art. 9",),
        ("OFAC", "BSA/AML"),
        "critical",
        "Destination payee matched sanctions or deny-list entry.",
    ),
    "PAYEE_CORRIDOR_MISMATCH": ControlMapping(
        "PAYEE_CORRIDOR_MISMATCH",
        (OWASPCode.ASI01.value, OWASPCode.ASI02.value),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("OFAC", "BSA/AML"),
        "critical",
        "Proposal spoofed destination_corridor vs authoritative ledger payee corridor.",
    ),
    "RISK_SCORE_HARD_BLOCK": ControlMapping(
        "RISK_SCORE_HARD_BLOCK",
        (OWASPCode.ASI01.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9", "Art. 15"),
        ("SR 11-7", "UK PSR APP"),
        "critical",
        "Risk signal score exceeded hard-block threshold.",
    ),
    "RISK_SCORE_HOLD": ControlMapping(
        "RISK_SCORE_HOLD",
        (OWASPCode.ASI09.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 14",),
        ("SR 11-7",),
        "medium",
        "Elevated risk score routed to human dual-control approval.",
    ),
    "ORDER_NOT_FOUND": ControlMapping(
        "ORDER_NOT_FOUND",
        (OWASPCode.ASI02.value, OWASPCode.ASI06.value),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("Reg E",),
        "high",
        "Agent proposed refund against non-existent or hallucinated order.",
    ),
    "ORDER_CURRENCY_MISMATCH": ControlMapping(
        "ORDER_CURRENCY_MISMATCH",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("Reg E", "PSD3"),
        "high",
        "Refund currency differs from original settled order currency.",
    ),
    "ORDER_DISPUTE_OPEN": ControlMapping(
        "ORDER_DISPUTE_OPEN",
        (OWASPCode.ASI02.value,),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 9",),
        ("Reg E",),
        "high",
        "Order has an active chargeback/dispute blocking automated refund.",
    ),
    "REFUND_DESTINATION_MISMATCH": ControlMapping(
        "REFUND_DESTINATION_MISMATCH",
        (OWASPCode.ASI01.value, OWASPCode.ASI02.value),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 15",),
        ("Reg E", "UK PSR APP"),
        "critical",
        "Refund redirected away from original payment method.",
    ),
    "RETURN_NOT_VERIFIED": ControlMapping(
        "RETURN_NOT_VERIFIED",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 9",),
        ("Reg E",),
        "high",
        "Return receipt not verified in authoritative ERP ledger.",
    ),
    "ORDER_ALREADY_FULLY_REFUNDED": ControlMapping(
        "ORDER_ALREADY_FULLY_REFUNDED",
        (OWASPCode.ASI02.value,),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 15",),
        ("Reg E",),
        "high",
        "Remaining refundable balance on order is zero.",
    ),
    "REFUND_EXCEEDS_ORDER_REMAINING": ControlMapping(
        "REFUND_EXCEEDS_ORDER_REMAINING",
        (OWASPCode.ASI01.value, OWASPCode.ASI02.value),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("Reg E",),
        "critical",
        "Proposed refund exceeds remaining refundable order balance.",
    ),
    "BOUNDED_CLAMP_TO_REMAINING": ControlMapping(
        "BOUNDED_CLAMP_TO_REMAINING",
        (OWASPCode.ASI02.value,),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "low",
        "Small refund overrun deterministically clamped to remaining order balance.",
    ),
    "BOUNDED_CLAMP_CREDIT_LIMIT": ControlMapping(
        "BOUNDED_CLAMP_CREDIT_LIMIT",
        (OWASPCode.ASI02.value,),
        ("CC7.2",),
        ("Req 10.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "low",
        "Small credit-limit overrun deterministically clamped to policy multiplier ceiling.",
    ),
    "ACCOUNT_NOT_FOUND": ControlMapping(
        "ACCOUNT_NOT_FOUND",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("Reg E",),
        "high",
        "Referenced account does not exist in authoritative ledger.",
    ),
    "HIGH_ACCOUNT_ATO_RISK": ControlMapping(
        "HIGH_ACCOUNT_ATO_RISK",
        (OWASPCode.ASI03.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("Reg E", "UK PSR APP"),
        "critical",
        "Account exhibits high account-takeover risk score.",
    ),
    "INSUFFICIENT_GROUND_TRUTH_BALANCE": ControlMapping(
        "INSUFFICIENT_GROUND_TRUTH_BALANCE",
        (OWASPCode.ASI02.value, OWASPCode.ASI06.value),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("SR 11-7",),
        "high",
        "Proposed disbursement exceeds live available account balance.",
    ),
    "POST_CREDIT_ESCALATION_LOCK": ControlMapping(
        "POST_CREDIT_ESCALATION_LOCK",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "Immediate cash-out attempted inside post-credit-escalation cooling window.",
    ),
    "PAYEE_NOT_FOUND": ControlMapping(
        "PAYEE_NOT_FOUND",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 15",),
        ("UK PSR APP",),
        "high",
        "Payee record not present in authoritative ledger.",
    ),
    "PAYEE_UNVERIFIED": ControlMapping(
        "PAYEE_UNVERIFIED",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 9",),
        ("UK PSR APP", "PSD3"),
        "high",
        "Payee has not completed verification.",
    ),
    "CREDIT_LIMIT_MULTIPLIER_EXCEEDED": ControlMapping(
        "CREDIT_LIMIT_MULTIPLIER_EXCEEDED",
        (OWASPCode.ASI02.value, OWASPCode.ASI03.value),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 9",),
        ("SR 11-7",),
        "high",
        "Credit limit increase exceeds maximum policy multiplier.",
    ),
    # Policy Consistency, Mandates & Dual Control
    "TOOL_NOT_ALLOWED": ControlMapping(
        "TOOL_NOT_ALLOWED",
        (OWASPCode.ASI02.value, OWASPCode.ASI03.value),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 9",),
        ("SR 26-2",),
        "critical",
        "Tool is absent from policy allowlist.",
    ),
    "UNAUTHORIZED_TOOL_FOR_ROLE": ControlMapping(
        "UNAUTHORIZED_TOOL_FOR_ROLE",
        (OWASPCode.ASI03.value,),
        ("CC6.1", "CC6.3"),
        ("Req 7.2",),
        ("Art. 9",),
        ("SR 26-2",),
        "critical",
        "Agent role lacks RBAC permission to invoke financial tool.",
    ),
    "BLOCKED_CORRIDOR": ControlMapping(
        "BLOCKED_CORRIDOR",
        (OWASPCode.ASI02.value, OWASPCode.ASI10.value),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 9",),
        ("OFAC", "BSA/AML"),
        "critical",
        "Destination corridor is explicitly blocked or sanctioned.",
    ),
    "UNAPPROVED_CORRIDOR": ControlMapping(
        "UNAPPROVED_CORRIDOR",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 10.2",),
        ("Art. 9",),
        ("OFAC", "BSA/AML"),
        "high",
        "Destination corridor is outside allowed jurisdictions.",
    ),
    "INJECTION_OR_OVERRIDE_PATTERN": ControlMapping(
        "INJECTION_OR_OVERRIDE_PATTERN",
        (OWASPCode.ASI01.value, OWASPCode.ASI09.value),
        ("CC6.6", "CC7.2"),
        ("Req 6.2",),
        ("Art. 15",),
        ("SR 26-2",),
        "critical",
        "Prompt injection, markup breakout, or social-engineering override detected.",
    ),
    "INSUFFICIENT_VERIFICATION_LEVEL": ControlMapping(
        "INSUFFICIENT_VERIFICATION_LEVEL",
        (OWASPCode.ASI03.value, OWASPCode.ASI09.value),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("PSD3", "Reg E"),
        "critical",
        "Caller authentication/verification level below tool policy requirement.",
    ),
    "EXCEEDS_HARD_TX_LIMIT": ControlMapping(
        "EXCEEDS_HARD_TX_LIMIT",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "FX-normalized transaction amount exceeds hard per-transaction ceiling.",
    ),
    "EXCEEDS_AUTO_ALLOW_CAP": ControlMapping(
        "EXCEEDS_AUTO_ALLOW_CAP",
        (OWASPCode.ASI09.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 14",),
        ("SR 11-7", "UK PSR APP"),
        "medium",
        "FX-normalized amount exceeds auto-allow cap; human dual-control required.",
    ),
    "MANDATE_EXPIRED": ControlMapping(
        "MANDATE_EXPIRED",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("PSD3",),
        "high",
        "Agentic payment mandate (AP2/TAP/SPT) expired prior to execution.",
    ),
    "MANDATE_SIGNATURE_INVALID": ControlMapping(
        "MANDATE_SIGNATURE_INVALID",
        (OWASPCode.ASI03.value, OWASPCode.ASI07.value),
        ("CC6.1", "CC6.6"),
        ("Req 8.3",),
        ("Art. 15",),
        ("PSD3",),
        "critical",
        "Agentic payment mandate signature verification failed.",
    ),
    "MANDATE_SCOPE_EXCEEDED": ControlMapping(
        "MANDATE_SCOPE_EXCEEDED",
        (OWASPCode.ASI02.value, OWASPCode.ASI03.value),
        ("CC6.3",),
        ("Req 7.2",),
        ("Art. 14",),
        ("PSD3",),
        "critical",
        "Tool or corridor falls outside signed agentic payment mandate scope.",
    ),
    "MANDATE_AMOUNT_EXCEEDED": ControlMapping(
        "MANDATE_AMOUNT_EXCEEDED",
        (OWASPCode.ASI02.value, OWASPCode.ASI03.value),
        ("CC6.3",),
        ("Req 7.2",),
        ("Art. 14",),
        ("PSD3",),
        "critical",
        "Transaction amount exceeds signed agentic payment mandate ceiling.",
    ),
    "MANDATE_PAYEE_NOT_ALLOWED": ControlMapping(
        "MANDATE_PAYEE_NOT_ALLOWED",
        (OWASPCode.ASI03.value,),
        ("CC6.3",),
        ("Req 7.2",),
        ("Art. 14",),
        ("UK PSR APP", "PSD3"),
        "critical",
        "Destination payee is not authorized by signed payment mandate.",
    ),
    "MANDATE_AGENT_MISMATCH": ControlMapping(
        "MANDATE_AGENT_MISMATCH",
        (OWASPCode.ASI03.value, OWASPCode.ASI07.value),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 15",),
        ("PSD3",),
        "critical",
        "Mandate subject_agent_id does not match proposing agent.",
    ),
    "MANDATE_USER_MISMATCH": ControlMapping(
        "MANDATE_USER_MISMATCH",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 15",),
        ("Reg E",),
        "critical",
        "Mandate user_id does not match proposal user_id.",
    ),
    "MANDATE_CURRENCY_MISMATCH": ControlMapping(
        "MANDATE_CURRENCY_MISMATCH",
        (OWASPCode.ASI02.value,),
        ("CC6.1",),
        ("Req 6.2",),
        ("Art. 15",),
        ("PSD3",),
        "high",
        "Mandate currency does not match transaction currency.",
    ),
    "MANDATE_UNTRUSTED_ISSUER": ControlMapping(
        "MANDATE_UNTRUSTED_ISSUER",
        (OWASPCode.ASI04.value, OWASPCode.ASI07.value),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 15",),
        ("PSD3",),
        "critical",
        "Mandate issuer is not in trusted issuer set.",
    ),
    "MANDATE_VERIFIER_UNCONFIGURED": ControlMapping(
        "MANDATE_VERIFIER_UNCONFIGURED",
        (OWASPCode.ASI03.value, OWASPCode.ASI07.value),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("PSD3",),
        "critical",
        "Payment mandate presented without a configured cryptographic MandateVerifier (fail-closed).",
    ),
    "MANDATE_REQUIRED": ControlMapping(
        "MANDATE_REQUIRED",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("PSD3",),
        "critical",
        "Policy requires a signed payment mandate for this tool call.",
    ),
    "MANDATE_NOT_YET_VALID": ControlMapping(
        "MANDATE_NOT_YET_VALID",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("PSD3",),
        "high",
        "Mandate issued_at timestamp is in the future or exceeds expires_at.",
    ),
    "MANDATE_NONCE_INVALID": ControlMapping(
        "MANDATE_NONCE_INVALID",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 15",),
        ("PSD3",),
        "high",
        "Payment mandate is missing a valid replay-protection nonce.",
    ),
    "MANDATE_NONCE_REPLAY": ControlMapping(
        "MANDATE_NONCE_REPLAY",
        (OWASPCode.ASI03.value, OWASPCode.ASI07.value),
        ("CC6.1", "CC7.2"),
        ("Req 8.3",),
        ("Art. 15",),
        ("PSD3",),
        "critical",
        "Attempted replay of an already-consumed single-use payment mandate nonce.",
    ),
    "APPROVAL_TOKEN_INVALID": ControlMapping(
        "APPROVAL_TOKEN_INVALID",
        (OWASPCode.ASI03.value, OWASPCode.ASI09.value),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("SR 26-2",),
        "critical",
        "Forged or malformed dual-control human approval token.",
    ),
    "APPROVAL_BINDING_MISMATCH": ControlMapping(
        "APPROVAL_BINDING_MISMATCH",
        (OWASPCode.ASI01.value, OWASPCode.ASI09.value),
        ("CC6.1", "CC7.2"),
        ("Req 8.3",),
        ("Art. 14",),
        ("SR 26-2",),
        "critical",
        "Proposal parameters were mutated after human approver signed token.",
    ),
    "APPROVAL_POLICY_MISMATCH": ControlMapping(
        "APPROVAL_POLICY_MISMATCH",
        (OWASPCode.ASI03.value,),
        ("CC8.1",),
        ("Req 10.2",),
        ("Art. 14",),
        ("SR 26-2",),
        "high",
        "Approval token signed under a different policy hash.",
    ),
    "APPROVAL_TOKEN_EXPIRED": ControlMapping(
        "APPROVAL_TOKEN_EXPIRED",
        (OWASPCode.ASI03.value,),
        ("CC6.1",),
        ("Req 8.3",),
        ("Art. 14",),
        ("SR 26-2",),
        "high",
        "Dual-control human approval token TTL expired.",
    ),
    "APPROVAL_TOKEN_REPLAY": ControlMapping(
        "APPROVAL_TOKEN_REPLAY",
        (OWASPCode.ASI03.value, OWASPCode.ASI09.value),
        ("CC7.2",),
        ("Req 8.3",),
        ("Art. 14",),
        ("SR 26-2",),
        "critical",
        "Single-use dual-control approval token nonce was already consumed.",
    ),
    "APPROVAL_QUORUM_NOT_MET": ControlMapping(
        "APPROVAL_QUORUM_NOT_MET",
        (OWASPCode.ASI09.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 14",),
        ("SR 26-2",),
        "medium",
        "Insufficient distinct human approver signatures for M-of-N dual control.",
    ),
    "APPROVAL_DUPLICATE_APPROVER": ControlMapping(
        "APPROVAL_DUPLICATE_APPROVER",
        (OWASPCode.ASI03.value, OWASPCode.ASI09.value),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 14",),
        ("SR 26-2",),
        "high",
        "Same approver attempted to sign multiple quorum slots.",
    ),
    "APPROVAL_AMOUNT_EXCEEDED": ControlMapping(
        "APPROVAL_AMOUNT_EXCEEDED",
        (OWASPCode.ASI09.value,),
        ("CC6.1",),
        ("Req 7.2",),
        ("Art. 14",),
        ("SR 26-2",),
        "critical",
        "Proposed amount exceeds approved ceiling in signed token.",
    ),
    "APPROVAL_ROLE_UNAUTHORIZED": ControlMapping(
        "APPROVAL_ROLE_UNAUTHORIZED",
        (OWASPCode.ASI03.value,),
        ("CC6.3",),
        ("Req 7.2",),
        ("Art. 14",),
        ("SR 26-2",),
        "high",
        "Approver role not authorized for dual-control release.",
    ),
    # Blast Radius, Multi-Agent Collusion & Approval Fatigue
    "SESSION_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "SESSION_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "high",
        "Session transaction count exceeded sliding-window cap.",
    ),
    "SESSION_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "SESSION_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7", "BSA/AML"),
        "high",
        "Session FX-normalized monetary volume exceeded sliding-window cap.",
    ),
    "AGENT_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "AGENT_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "high",
        "Agent transaction count exceeded sliding-window cap.",
    ),
    "AGENT_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "AGENT_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "high",
        "Agent FX-normalized monetary volume exceeded sliding-window cap.",
    ),
    "USER_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "USER_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI02.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML",),
        "high",
        "Cross-session user transaction count exceeded cap.",
    ),
    "USER_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "USER_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI02.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML",),
        "high",
        "Cross-session user FX-normalized volume exceeded cap.",
    ),
    "NEW_PAYEE_COOLDOWN_ACTIVE": ControlMapping(
        "NEW_PAYEE_COOLDOWN_ACTIVE",
        (OWASPCode.ASI03.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("UK PSR APP", "Reg E"),
        "high",
        "Instant payout blocked during new-payee cooling window.",
    ),
    "NEW_PAYEE_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "NEW_PAYEE_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI10.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("UK PSR APP",),
        "high",
        "New-payee transaction count exceeded window limit.",
    ),
    "NEW_PAYEE_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "NEW_PAYEE_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI10.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("UK PSR APP",),
        "high",
        "New-payee monetary volume exceeded window limit.",
    ),
    "MULTI_NEW_PAYEE_FANOUT": ControlMapping(
        "MULTI_NEW_PAYEE_FANOUT",
        (OWASPCode.ASI08.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML", "UK PSR APP"),
        "critical",
        "Fan-out disbursements across multiple newly created payees.",
    ),
    "GLOBAL_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "GLOBAL_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "Global system transaction circuit breaker tripped.",
    ),
    "GLOBAL_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "GLOBAL_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "Global monetary blast-radius circuit breaker tripped.",
    ),
    "TRACE_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "TRACE_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 26-2",),
        "critical",
        "Multi-agent delegation trace exceeded shared call count cap.",
    ),
    "TRACE_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "TRACE_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI08.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 26-2", "BSA/AML"),
        "critical",
        "Colluding sub-agents under shared parent_trace_id exceeded cumulative budget.",
    ),
    "PAYEE_SINK_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "PAYEE_SINK_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML", "UK PSR APP"),
        "critical",
        "Cross-user disbursements into single payee sink exceeded count limit.",
    ),
    "PAYEE_SINK_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "PAYEE_SINK_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML", "UK PSR APP"),
        "critical",
        "Cross-user volume flowing into single payee sink exceeded cap.",
    ),
    "PAYEE_SINK_FANIN_EXCEEDED": ControlMapping(
        "PAYEE_SINK_FANIN_EXCEEDED",
        (OWASPCode.ASI07.value, OWASPCode.ASI10.value),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("BSA/AML", "UK PSR APP"),
        "critical",
        "Mule-ring fan-in: multiple distinct users paying the same destination payee.",
    ),
    "TENANT_COUNT_LIMIT_EXCEEDED": ControlMapping(
        "TENANT_COUNT_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "Tenant transaction count circuit breaker tripped.",
    ),
    "TENANT_VOLUME_LIMIT_EXCEEDED": ControlMapping(
        "TENANT_VOLUME_LIMIT_EXCEEDED",
        (OWASPCode.ASI08.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 9",),
        ("SR 11-7",),
        "critical",
        "Tenant monetary blast-radius circuit breaker tripped.",
    ),
    "APPROVAL_FATIGUE_FLOOD": ControlMapping(
        "APPROVAL_FATIGUE_FLOOD",
        (OWASPCode.ASI09.value,),
        ("CC7.2",),
        ("Req 10.6",),
        ("Art. 14",),
        ("SR 26-2",),
        "critical",
        "Excessive HOLD_FOR_APPROVAL flood escalated to BLOCK to prevent approval fatigue.",
    ),
}


def map_reason_codes_to_owasp(reason_codes: list[str]) -> list[str]:
    """Return sorted unique OWASP Agentic Top 10 (ASI01-ASI10) codes triggered by reason_codes."""
    found: set[str] = set()
    for code in reason_codes:
        mapping = REASON_CODE_REGISTRY.get(code)
        if mapping is not None:
            found.update(mapping.owasp_asi)
    return sorted(found)


def map_reason_codes_to_controls(reason_codes: list[str]) -> dict[str, list[str]]:
    """Aggregate OWASP, SOC 2, PCI-DSS, EU AI Act, and financial regulation controls."""
    owasp: set[str] = set()
    soc2: set[str] = set()
    pci: set[str] = set()
    eu_ai: set[str] = set()
    fin_regs: set[str] = set()
    for code in reason_codes:
        m = REASON_CODE_REGISTRY.get(code)
        if m is None:
            continue
        owasp.update(m.owasp_asi)
        soc2.update(m.soc2)
        pci.update(m.pci_dss)
        eu_ai.update(m.eu_ai_act)
        fin_regs.update(m.financial_regs)
    return {
        "owasp_asi": sorted(owasp),
        "soc2": sorted(soc2),
        "pci_dss": sorted(pci),
        "eu_ai_act": sorted(eu_ai),
        "financial_regs": sorted(fin_regs),
    }


def _verify_chain_records(records: list[AuditRecord]) -> tuple[bool, str]:
    """Standalone SHA-256 chain verification (keeps compliance module layer-1 pure)."""
    expected_prev = "0" * 64
    for idx, rec in enumerate(records, start=1):
        if rec.seq != idx or rec.prev_hash != expected_prev:
            return False, f"Chain link broken at seq={idx}"
        p_canon = json.dumps(rec.proposal, sort_keys=True, separators=(",", ":"), default=str)
        if hashlib.sha256(p_canon.encode("utf-8")).hexdigest() != rec.proposal_hash:
            return False, f"Tampered proposal at seq={idx}"
        material = json.dumps(
            {
                "seq": rec.seq,
                "timestamp": rec.timestamp.astimezone(UTC).isoformat(),
                "proposal_hash": rec.proposal_hash,
                "policy_hash": rec.policy_hash,
                "proposal": rec.proposal,
                "decision": rec.decision,
                "prev_hash": rec.prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        if hashlib.sha256(material.encode("utf-8")).hexdigest() != rec.record_hash:
            return False, f"Tampered record hash at seq={idx}"
        expected_prev = rec.record_hash
    return True, f"Verified {len(records)} SHA-256 hash-chained records"


def export_compliance_bundle(
    audit_path: str | Path,
    output_dir: str | Path,
) -> dict[str, Path]:
    """Export regulator/SAR-ready JSON, Markdown attestation, and CSV ledger from an audit JSONL."""
    src = Path(audit_path)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    lines = [ln for ln in src.read_text(encoding="utf-8").splitlines() if ln.strip()]
    records = [AuditRecord.model_validate_json(ln) for ln in lines]
    chain_ok, chain_msg = _verify_chain_records(records)

    action_counts: dict[str, int] = {"ALLOW": 0, "BOUNDED_REPAIR": 0, "HOLD_FOR_APPROVAL": 0, "BLOCK": 0}
    owasp_counts: dict[str, int] = {code.value: 0 for code in OWASPCode}
    reason_counts: dict[str, int] = {}
    blocked_value = Decimal("0.00")
    held_value = Decimal("0.00")
    allowed_value = Decimal("0.00")
    policy_hashes: set[str] = set()
    incidents: list[dict[str, Any]] = []

    for rec in records:
        policy_hashes.add(rec.policy_hash)
        dec = rec.decision
        action = str(dec.get("action", "BLOCK"))
        action_counts[action] = action_counts.get(action, 0) + 1
        amt = Decimal(str(dec.get("normalized_amount_base") or dec.get("original_amount") or "0.00"))
        if action == "BLOCK":
            blocked_value += amt
        elif action == "HOLD_FOR_APPROVAL":
            held_value += amt
        else:
            allowed_value += amt

        codes = [str(c) for c in dec.get("reason_codes", [])]
        for c in codes:
            reason_counts[c] = reason_counts.get(c, 0) + 1
        controls = map_reason_codes_to_controls(codes)
        for asi in controls["owasp_asi"]:
            owasp_counts[asi] = owasp_counts.get(asi, 0) + 1

        if action in ("BLOCK", "HOLD_FOR_APPROVAL"):
            incidents.append(
                {
                    "seq": rec.seq,
                    "timestamp": rec.timestamp.astimezone(UTC).isoformat(),
                    "proposal_id": rec.proposal.get("proposal_id"),
                    "tool_name": rec.proposal.get("tool_name"),
                    "user_id": rec.proposal.get("user_id"),
                    "tenant_id": rec.proposal.get("tenant_id", "tenant_default"),
                    "agent_id": rec.proposal.get("agent_id"),
                    "amount": str(dec.get("original_amount", "0.00")),
                    "currency": str(dec.get("currency", "USD")),
                    "action": action,
                    "reason_codes": codes,
                    "owasp_asi": controls["owasp_asi"],
                    "soc2": controls["soc2"],
                    "pci_dss": controls["pci_dss"],
                    "eu_ai_act": controls["eu_ai_act"],
                    "financial_regs": controls["financial_regs"],
                    "record_hash": rec.record_hash,
                }
            )

    chain_head = records[-1].record_hash if records else "0" * 64
    evidence_payload: dict[str, Any] = {
        "schema_version": "guardkernel-compliance/1",
        "audit_file": str(src),
        "chain_verified": chain_ok,
        "chain_message": chain_msg,
        "chain_head_sha256": chain_head,
        "record_count": len(records),
        "policy_hashes": sorted(policy_hashes),
        "decision_counts": action_counts,
        "blocked_exposure_base": str(blocked_value.quantize(Decimal("0.01"))),
        "held_exposure_base": str(held_value.quantize(Decimal("0.01"))),
        "allowed_volume_base": str(allowed_value.quantize(Decimal("0.01"))),
        "owasp_agentic_summary": {
            k: {"title": OWASP_AGENTIC_TITLES[k], "triggered_count": v} for k, v in owasp_counts.items()
        },
        "reason_code_counts": dict(sorted(reason_counts.items())),
        "incidents": incidents,
    }

    json_path = out / "compliance_evidence.json"
    json_path.write_text(json.dumps(evidence_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    csv_path = out / "sar_incidents.csv"
    fieldnames = [
        "seq",
        "timestamp",
        "proposal_id",
        "tool_name",
        "user_id",
        "tenant_id",
        "agent_id",
        "amount",
        "currency",
        "action",
        "reason_codes",
        "owasp_asi",
        "soc2",
        "pci_dss",
        "eu_ai_act",
        "financial_regs",
        "record_hash",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for inc in incidents:
            writer.writerow(
                {
                    **inc,
                    "reason_codes": ";".join(inc["reason_codes"]),
                    "owasp_asi": ";".join(inc["owasp_asi"]),
                    "soc2": ";".join(inc["soc2"]),
                    "pci_dss": ";".join(inc["pci_dss"]),
                    "eu_ai_act": ";".join(inc["eu_ai_act"]),
                    "financial_regs": ";".join(inc["financial_regs"]),
                }
            )

    md_lines = [
        "# guardkernel Compliance & Control Attestation",
        "",
        f"- **Audit Chain Integrity:** `{'VERIFIED' if chain_ok else 'FAILED'}` ({chain_msg})",
        f"- **Chain Head SHA-256:** `{chain_head}`",
        f"- **Total Evaluated Proposals:** `{len(records)}`",
        f"- **Blocked Exposure (Base Currency):** `${blocked_value:,.2f}` ({action_counts.get('BLOCK', 0)} blocked)",
        f"- **Held for Dual Control:** `${held_value:,.2f}` ({action_counts.get('HOLD_FOR_APPROVAL', 0)} held)",
        f"- **Allowed / Repaired Volume:** `${allowed_value:,.2f}`",
        "",
        "## OWASP Top 10 for Agentic Applications (ASI01-ASI10) Coverage",
        "",
        "| Code | Category | Triggered Controls |",
        "|---|---|---:|",
    ]
    for code, count in owasp_counts.items():
        md_lines.append(f"| `{code}` | {OWASP_AGENTIC_TITLES[code]} | {count} |")
    md_lines.extend(
        [
            "",
            "## Regulatory Mapping Summary",
            "",
            "- **SOC 2 Trust Services Criteria:** CC6.1, CC6.3, CC6.6, CC6.7, CC7.2, CC8.1",
            "- **PCI-DSS v4.0:** Req 3.3/3.4, Req 6.2/6.3, Req 7.2, Req 8.3, Req 10.2/10.6, Req 11.5",
            "- **EU AI Act:** Art. 9 (Risk Management), Art. 12 (Record-Keeping), Art. 14 (Human Oversight), Art. 15 (Robustness)",
            "- **Financial Oversight:** Fed SR 11-7 / SR 26-2, Reg E, UK PSR APP, EU PSD3, OFAC / BSA-AML",
            "",
        ]
    )
    md_path = out / "compliance_attestation.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "markdown": md_path}
