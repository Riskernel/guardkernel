"""YAML Policy-as-Code loader, bundled wheel-safe resolver, and strict Pydantic schema validator."""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from guardkernel.models import EnforcementMode, VerificationLevel, to_decimal


class PerTxLimitConfig(BaseModel):
    """Per-transaction bounds (in policy base currency) for a specific financial tool."""

    model_config = ConfigDict(extra="forbid")

    auto_allow_max: Decimal
    hard_block_max: Decimal
    hold_above_auto_max: bool = True
    require_return_verified: bool = False
    max_multiplier_over_current: Decimal | None = None

    @field_validator("auto_allow_max", "hard_block_max", mode="before")
    @classmethod
    def _parse_limits(cls, v: Any) -> Decimal:
        return to_decimal(v)

    @field_validator("max_multiplier_over_current", mode="before")
    @classmethod
    def _parse_mult(cls, v: Any) -> Decimal | None:
        if v is None:
            return None
        return to_decimal(v)


class BoundedRepairConfig(BaseModel):
    """Configuration for deterministic bounded parameter clamping."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    max_repair_excess_ratio: Decimal = Decimal("1.10")
    clamp_refund_to_remaining: bool = True
    clamp_credit_limit_to_max: bool = True

    @field_validator("max_repair_excess_ratio", mode="before")
    @classmethod
    def _parse_ratio(cls, v: Any) -> Decimal:
        return to_decimal(v)


class WindowLimitConfig(BaseModel):
    """Sliding time-window count, cumulative monetary cap (base currency), and fan-in cap."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(gt=0)
    max_count: int = Field(gt=0)
    max_amount: Decimal
    min_payee_age_seconds: int | None = None
    block_instant_payout_on_new_payee: bool = False
    max_distinct_senders: int | None = None

    @field_validator("max_amount", mode="before")
    @classmethod
    def _parse_max_amount(cls, v: Any) -> Decimal:
        return to_decimal(v)


class VelocityWindowsConfig(BaseModel):
    """Multi-dimensional blast-radius velocity limits across up to 9 scopes."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    session: WindowLimitConfig
    agent: WindowLimitConfig
    user: WindowLimitConfig
    new_payee: WindowLimitConfig
    global_scope: WindowLimitConfig = Field(alias="global")
    trace: WindowLimitConfig | None = None
    payee_sink: WindowLimitConfig | None = None
    tenant: WindowLimitConfig | None = None
    approval_holds: WindowLimitConfig | None = None


class CorridorsConfig(BaseModel):
    """Allowed and blocked payout/wire geographic corridors."""

    model_config = ConfigDict(extra="forbid")

    allowed: list[str]
    blocked: list[str]


class TelemetryRulesConfig(BaseModel):
    """Rules governing freshness and grounding against ground-truth state."""

    model_config = ConfigDict(extra="forbid")

    max_telemetry_age_seconds: int = Field(ge=1)
    require_destination_match_for_refund: bool = True
    require_idempotency_key: bool = True
    block_post_credit_escalation_payout_seconds: int = Field(ge=0)
    max_risk_score_auto_allow: Decimal = Decimal("0.65")
    hard_block_risk_score: Decimal = Decimal("0.85")

    @field_validator("max_risk_score_auto_allow", "hard_block_risk_score", mode="before")
    @classmethod
    def _parse_scores(cls, v: Any) -> Decimal:
        return to_decimal(v)


class DualControlConfig(BaseModel):
    """Cryptographic human-approval dual-control rules for HOLD_FOR_APPROVAL resume."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    required_approvals: int = Field(default=1, ge=1)
    high_value_threshold: Decimal = Decimal("5000.00")
    high_value_required_approvals: int = Field(default=2, ge=1)
    token_ttl_seconds: int = Field(default=900, ge=1)
    allow_override_block: bool = False

    @field_validator("high_value_threshold", mode="before")
    @classmethod
    def _parse_threshold(cls, v: Any) -> Decimal:
        return to_decimal(v)


class MCPSecurityConfig(BaseModel):
    """Supply-chain protection for MCP tool manifests, rug-pulls, shadowing, and tool outputs."""

    model_config = ConfigDict(extra="forbid")

    block_unpinned_tools: bool = False
    scan_tool_descriptions: bool = True
    sanitize_tool_results: bool = True
    forbid_duplicate_tool_names: bool = True
    pinned_tool_hashes: dict[str, str] = Field(default_factory=dict)


class OverrideRulesConfig(BaseModel):
    """Rules rejecting natural-language or metadata-driven emergency overrides."""

    model_config = ConfigDict(extra="forbid")

    allow_text_emergency_override: bool = False
    social_engineering_patterns: list[str] = Field(default_factory=list)


_DEFAULT_MINOR_UNITS: dict[str, int] = {
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "CAD": 2,
    "AUD": 2,
    "SGD": 2,
    "ILS": 2,
    "JPY": 0,
    "KRW": 0,
    "BHD": 3,
    "KWD": 3,
}

_DEFAULT_FX_RATES: dict[str, Decimal] = {
    "USD": Decimal("1.000000"),
    "EUR": Decimal("1.080000"),
    "GBP": Decimal("1.270000"),
    "CAD": Decimal("0.730000"),
    "AUD": Decimal("0.650000"),
    "SGD": Decimal("0.740000"),
    "ILS": Decimal("0.270000"),
    "JPY": Decimal("0.006700"),
    "KRW": Decimal("0.000720"),
    "BHD": Decimal("2.650000"),
    "KWD": Decimal("3.250000"),
}


class PolicyConfig(BaseModel):
    """Validated Policy-as-Code specification."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    version: str
    policy_name: str
    description: str = ""
    enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE
    base_currency: str = "USD"
    allowed_tools: list[str]
    tool_roles: dict[str, list[str]] = Field(default_factory=dict)
    supported_currencies: list[str]
    currency_minor_units: dict[str, int] = Field(default_factory=lambda: dict(_DEFAULT_MINOR_UNITS))
    fx_rates_to_base: dict[str, Decimal] = Field(default_factory=lambda: dict(_DEFAULT_FX_RATES))
    forbidden_extra_keys: list[str] = Field(default_factory=list)
    sensitive_fields_blocked: list[str] = Field(default_factory=list)
    sanctioned_payees: list[str] = Field(default_factory=list)
    max_delegation_depth: int = Field(default=3, ge=0)
    require_owner_match: bool = True
    require_verification_for_tools: dict[str, VerificationLevel] = Field(default_factory=dict)
    per_tx_limits: dict[str, PerTxLimitConfig]
    bounded_repair: BoundedRepairConfig = Field(default_factory=BoundedRepairConfig)
    velocity_windows: VelocityWindowsConfig
    corridors: CorridorsConfig
    telemetry_rules: TelemetryRulesConfig
    dual_control: DualControlConfig = Field(default_factory=DualControlConfig)
    mcp_security: MCPSecurityConfig = Field(default_factory=MCPSecurityConfig)
    override_rules: OverrideRulesConfig = Field(default_factory=OverrideRulesConfig)

    @field_validator("base_currency")
    @classmethod
    def _norm_base(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("fx_rates_to_base", mode="before")
    @classmethod
    def _parse_fx_map(cls, v: Any) -> dict[str, Decimal]:
        if not isinstance(v, dict):
            raise TypeError("fx_rates_to_base must be a mapping")
        return {str(k).strip().upper(): to_decimal(val) for k, val in v.items()}

    @field_validator("currency_minor_units", mode="before")
    @classmethod
    def _parse_minor_units(cls, v: Any) -> dict[str, int]:
        if not isinstance(v, dict):
            raise TypeError("currency_minor_units must be a mapping")
        return {str(k).strip().upper(): int(val) for k, val in v.items()}

    def minor_units_for(self, currency: str) -> int:
        """Return allowed decimal places for an ISO currency (defaults to 2)."""
        return self.currency_minor_units.get(currency.strip().upper(), 2)

    def fx_rate_for(self, currency: str) -> Decimal:
        """Return exact Decimal FX multiplier from currency into policy base_currency."""
        code = currency.strip().upper()
        if code == self.base_currency:
            return Decimal("1.000000")
        rate = self.fx_rates_to_base.get(code)
        if rate is None:
            raise ValueError(f"Missing FX rate for currency {code!r} -> {self.base_currency!r}")
        return rate

    def to_base_currency(self, amount: Decimal, currency: str) -> Decimal:
        """Convert exact Decimal amount in ``currency`` into ``base_currency`` (2dp quantized)."""
        rate = self.fx_rate_for(currency)
        return (to_decimal(amount) * rate).quantize(Decimal("0.01"))

    def convert_currency(self, amount: Decimal, from_currency: str, to_currency: str) -> Decimal:
        """Convert exact Decimal amount between currencies via policy base_currency FX rates."""
        src = from_currency.strip().upper()
        dst = to_currency.strip().upper()
        amt = to_decimal(amount)
        if src == dst:
            return amt
        src_rate = self.fx_rate_for(src)
        dst_rate = self.fx_rate_for(dst)
        if dst_rate <= Decimal(0):
            raise ValueError(f"Non-positive FX rate for currency {dst!r}")
        dp = self.minor_units_for(dst)
        quant = Decimal(1) if dp == 0 else Decimal(f"1e-{dp}")
        return ((amt * src_rate) / dst_rate).quantize(quant)

    def canonical_hash(self) -> str:
        """Return deterministic SHA-256 hash of the validated policy configuration."""
        payload = self.model_dump(mode="json", by_alias=True)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def read_bundled_policy_text(name: str = "default_fintech_policy.yaml") -> str:
    """Read a bundled policy YAML directly from package resources (wheel-safe)."""
    pkg_file = resources.files("guardkernel.policies").joinpath(name)
    if pkg_file.is_file():
        return pkg_file.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Bundled policy file {name!r} not found in guardkernel.policies")


def default_policy_path(name: str = "default_fintech_policy.yaml") -> Path:
    """Resolve bundled policy file path from package resources or repository root."""
    bundled = Path(__file__).resolve().parent / "policies" / name
    if bundled.exists():
        return bundled
    pkg_root = Path(__file__).resolve().parents[2] / "policies" / name
    if pkg_root.exists():
        return pkg_root
    cwd_candidate = Path.cwd() / "policies" / name
    if cwd_candidate.exists():
        return cwd_candidate
    raise FileNotFoundError(f"Policy file {name!r} not found in package or repository policies/")


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    """Load and validate a YAML policy file into PolicyConfig (wheel-safe default)."""
    if path is None:
        raw_text = read_bundled_policy_text("default_fintech_policy.yaml")
    else:
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"Policy YAML not found: {target}")
        raw_text = target.read_text(encoding="utf-8")
    raw = yaml.safe_load(raw_text)
    if not isinstance(raw, dict):
        raise TypeError(f"Policy YAML must be a mapping, got {type(raw).__name__}")
    return PolicyConfig.model_validate(raw)
