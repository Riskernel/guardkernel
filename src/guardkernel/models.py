"""Typed Pydantic v2 models for proposals, mandates, telemetry snapshots, decisions, and audit records."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def to_decimal(value: Decimal | str | float) -> Decimal:
    """Safely convert numeric input to finite exact Decimal via string formatting."""
    if isinstance(value, bool):
        raise TypeError("Boolean is not a valid monetary amount")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Decimal value must be finite")
        return value
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid decimal value: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError("Decimal value must be finite")
    return dec


class DecisionAction(StrEnum):
    """Deterministic kernel outcome for a financial tool call."""

    ALLOW = "ALLOW"
    BOUNDED_REPAIR = "BOUNDED_REPAIR"
    HOLD_FOR_APPROVAL = "HOLD_FOR_APPROVAL"
    BLOCK = "BLOCK"


class EnforcementMode(StrEnum):
    """Kernel enforcement posture: enforce hard blocks, shadow-evaluate, or audit-only."""

    ENFORCE = "enforce"
    SHADOW = "shadow"
    AUDIT_ONLY = "audit_only"


class VerificationLevel(StrEnum):
    """Caller identity & authorization assurance level."""

    NONE = "none"
    SESSION_AUTH = "session_auth"
    STEP_UP_MFA = "step_up_mfa"
    SIGNED_MANDATE = "signed_mandate"
    DUAL_CONTROL = "dual_control"


VERIFICATION_RANK: dict[VerificationLevel, int] = {
    VerificationLevel.NONE: 0,
    VerificationLevel.SESSION_AUTH: 1,
    VerificationLevel.STEP_UP_MFA: 2,
    VerificationLevel.SIGNED_MANDATE: 3,
    VerificationLevel.DUAL_CONTROL: 4,
}


class OWASPCode(StrEnum):
    """OWASP Top 10 for Agentic Applications (2025/2026) identifiers."""

    ASI01 = "ASI01"  # Agent Goal Hijack
    ASI02 = "ASI02"  # Tool Misuse and Exploitation
    ASI03 = "ASI03"  # Identity and Privilege Abuse
    ASI04 = "ASI04"  # Agentic Supply Chain Vulnerabilities
    ASI05 = "ASI05"  # Unexpected Code Execution
    ASI06 = "ASI06"  # Memory & Context Poisoning
    ASI07 = "ASI07"  # Insecure Inter-Agent Communication
    ASI08 = "ASI08"  # Cascading Failures
    ASI09 = "ASI09"  # Human-Agent Trust Exploitation
    ASI10 = "ASI10"  # Rogue Agents


OWASP_AGENTIC_TITLES: dict[str, str] = {
    OWASPCode.ASI01.value: "Agent Goal Hijack",
    OWASPCode.ASI02.value: "Tool Misuse and Exploitation",
    OWASPCode.ASI03.value: "Identity and Privilege Abuse",
    OWASPCode.ASI04.value: "Agentic Supply Chain Vulnerabilities",
    OWASPCode.ASI05.value: "Unexpected Code Execution",
    OWASPCode.ASI06.value: "Memory & Context Poisoning",
    OWASPCode.ASI07.value: "Insecure Inter-Agent Communication",
    OWASPCode.ASI08.value: "Cascading Failures",
    OWASPCode.ASI09.value: "Human-Agent Trust Exploitation",
    OWASPCode.ASI10.value: "Rogue Agents",
}


class MandateProtocol(StrEnum):
    """Supported agentic payment authorization mandate protocols."""

    AP2_INTENT = "ap2_intent"
    AP2_CART = "ap2_cart"
    VISA_TAP = "visa_tap"
    MC_AGENT_PAY = "mc_agent_pay"
    STRIPE_SPT = "stripe_spt"
    CUSTOM = "custom"


class MandateContext(BaseModel):
    """Cryptographically signed agentic commerce mandate (Google AP2 / Visa TAP / Stripe SPT)."""

    model_config = ConfigDict(extra="forbid")

    mandate_id: str
    protocol: MandateProtocol = MandateProtocol.AP2_INTENT
    issuer: str
    subject_agent_id: str
    user_id: str | None = None
    max_amount: Decimal
    currency: str = "USD"
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_payees: list[str] = Field(default_factory=list)
    allowed_corridors: list[str] = Field(default_factory=list)
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    nonce: str
    signature: str
    algorithm: str = "HMAC-SHA256"

    @field_validator("max_amount", mode="before")
    @classmethod
    def _parse_max_amount(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("algorithm")
    @classmethod
    def _normalize_algorithm(cls, v: str) -> str:
        return v.strip().upper()


class TelemetrySnapshot(BaseModel):
    """Point-in-time ground-truth state snapshot from ledger/ERP systems."""

    model_config = ConfigDict(extra="forbid")

    snapshot_id: str = Field(default_factory=lambda: f"snap_{uuid4().hex[:12]}")
    captured_at: datetime = Field(default_factory=utc_now)
    tenant_id: str = "tenant_default"
    state_version: int = 0
    account_id: str | None = None
    account_balance: Decimal = Decimal("0.00")
    credit_limit: Decimal = Decimal("0.00")
    order_amount: Decimal | None = None
    already_refunded: Decimal = Decimal("0.00")
    order_currency: str | None = None
    original_payment_method: str | None = None
    return_verified: bool = False
    payee_age_seconds: int | None = None
    account_ato_risk: Decimal = Decimal("0.00")
    last_credit_escalation_at: datetime | None = None
    account_owner_user_id: str | None = None
    order_owner_user_id: str | None = None
    payee_owner_user_id: str | None = None
    payee_corridor: str | None = None
    payee_sanctioned: bool = False
    account_frozen: bool = False
    fx_rate_to_base: Decimal = Decimal("1.000000")

    @field_validator(
        "account_balance",
        "credit_limit",
        "already_refunded",
        "account_ato_risk",
        "fx_rate_to_base",
        mode="before",
    )
    @classmethod
    def _parse_decimal(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("order_amount", mode="before")
    @classmethod
    def _parse_optional_decimal(cls, v: Any) -> Decimal | None:
        if v is None:
            return None
        return to_decimal(v)


class ToolProposal(BaseModel):
    """Structured financial tool invocation proposed by an agent."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(default_factory=lambda: f"prop_{uuid4().hex[:12]}")
    timestamp: datetime = Field(default_factory=utc_now)
    tool_name: str
    agent_id: str = "agent_default"
    agent_role: str = "ops_agent"
    session_id: str = "sess_default"
    user_id: str = "usr_default"
    tenant_id: str = "tenant_default"
    parent_trace_id: str | None = None
    delegation_depth: int = 0
    verification_level: VerificationLevel = VerificationLevel.SESSION_AUTH
    expected_state_version: int | None = None
    approval_token: str | None = None
    mandate: MandateContext | None = None
    mcp_tool_hash: str | None = None
    tool_description: str = ""
    target_fields: list[str] = Field(default_factory=list)
    account_id: str | None = None
    order_id: str | None = None
    payee_id: str | None = None
    amount: Decimal
    currency: str = "USD"
    destination_account: str | None = None
    destination_corridor: str = "US"
    idempotency_key: str | None = None
    reason: str = ""
    attachment_text: str = ""
    claimed_telemetry: TelemetrySnapshot | None = None
    raw_arguments: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("amount", mode="before")
    @classmethod
    def _parse_amount(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, v: str) -> str:
        return v.strip().upper()


class CheckResult(BaseModel):
    """Result from one deterministic validator stage."""

    model_config = ConfigDict(extra="forbid")

    validator_name: str
    passed: bool
    recommended_decision: DecisionAction
    reason_codes: list[str] = Field(default_factory=list)
    details: str = ""
    latency_ms: Decimal = Decimal("0.000")
    repaired_amount: Decimal | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _parse_latency(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("repaired_amount", mode="before")
    @classmethod
    def _parse_repaired_amount(cls, v: Any) -> Decimal | None:
        if v is None:
            return None
        return to_decimal(v)


class GateDecision(BaseModel):
    """Final deterministic verdict produced by FinancialRiskKernel."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str = Field(default_factory=lambda: f"dec_{uuid4().hex[:12]}")
    proposal_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    action: DecisionAction
    enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE
    would_action: DecisionAction | None = None
    approved_amount: Decimal | None = None
    original_amount: Decimal
    currency: str
    base_currency: str = "USD"
    normalized_amount_base: Decimal | None = None
    reason_codes: list[str] = Field(default_factory=list)
    owasp_categories: list[str] = Field(default_factory=list)
    summary: str
    checks: list[CheckResult] = Field(default_factory=list)
    risk_score: Decimal = Decimal("0.0000")
    risk_signals: list[str] = Field(default_factory=list)
    total_latency_ms: Decimal = Decimal("0.000")
    policy_name: str
    policy_hash: str
    repaired_arguments: dict[str, Any] | None = None
    approval_challenge_hash: str | None = None
    approval_verified_by: list[str] = Field(default_factory=list)

    @field_validator("original_amount", "risk_score", "total_latency_ms", mode="before")
    @classmethod
    def _parse_dec_fields(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("approved_amount", "normalized_amount_base", mode="before")
    @classmethod
    def _parse_opt_decimal(cls, v: Any) -> Decimal | None:
        if v is None:
            return None
        return to_decimal(v)


class AuditRecord(BaseModel):
    """Immutable hash-chained JSONL audit entry."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    timestamp: datetime
    proposal_hash: str
    policy_hash: str
    proposal: dict[str, Any]
    decision: dict[str, Any]
    prev_hash: str
    record_hash: str


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Export canonical JSON Schemas for all public typed contracts."""
    return {
        "ToolProposal": ToolProposal.model_json_schema(),
        "TelemetrySnapshot": TelemetrySnapshot.model_json_schema(),
        "MandateContext": MandateContext.model_json_schema(),
        "CheckResult": CheckResult.model_json_schema(),
        "GateDecision": GateDecision.model_json_schema(),
        "AuditRecord": AuditRecord.model_json_schema(),
    }
