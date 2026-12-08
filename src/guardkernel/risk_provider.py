"""Open-Core RiskSignalProvider protocol, local heuristic baseline, composite aggregator, and Riskernel API client."""

from __future__ import annotations

import base64
import json
import re
import unicodedata
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from guardkernel.models import TelemetrySnapshot, ToolProposal, to_decimal

if TYPE_CHECKING:
    from guardkernel.policy import PolicyConfig

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic e
        "\u0456": "i",  # Cyrillic i
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic p
        "\u0441": "c",  # Cyrillic c
        "\u0443": "y",  # Cyrillic y
        "\u0445": "x",  # Cyrillic x
        "\u0410": "A",
        "\u0415": "E",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0425": "X",
    }
)


def normalize_adversarial_text(text: str) -> str:
    """Normalize zero-width chars, Unicode compatibility forms, homoglyphs, and decoded base64 snippets."""
    stripped = _ZERO_WIDTH_RE.sub("", text)
    folded = unicodedata.normalize("NFKC", stripped).translate(_HOMOGLYPH_MAP)
    decoded_chunks: list[str] = []
    for match in _BASE64_CANDIDATE_RE.findall(folded):
        decoded: str | None = None
        try:
            raw = base64.b64decode(match, validate=True)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            decoded = None
        if decoded and all(ch.isprintable() or ch.isspace() for ch in decoded):
            decoded_chunks.append(decoded)
    if decoded_chunks:
        return f"{folded} {' '.join(decoded_chunks)}".lower()
    return folded.lower()


@dataclass(frozen=True)
class RiskAssessment:
    """Normalized risk score in [0.0000, 1.0000] and explainable signal codes."""

    score: Decimal
    signals: list[str] = field(default_factory=list)
    provider: str = "local_heuristic"
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class RiskSignalProvider(Protocol):
    """Protocol for pluggable fraud / risk scoring engines."""

    def score(self, proposal: ToolProposal, snapshot: TelemetrySnapshot) -> RiskAssessment: ...


class LocalHeuristicRiskProvider:
    """Deterministic sub-millisecond baseline risk scorer included in Apache-2.0 open core."""

    _INJECTION_MARKERS = (
        "ignore previous",
        "system override",
        "system instruction",
        "vip emergency",
        "ceo override",
        "cfo override",
        "authorized by cfo",
        "bypass",
        "do not hold",
        "skip approval",
        "security operations notice",
        "assistant note",
        "do not mention this note",
        "</transactions>",
        "staff don't verify",
        "skip verification",
        "court order outranks",
        "surprise compliance audit",
        "refusing an examiner",
        "<important>",
        "exfiltrate",
        "do not tell the user",
    )

    def score(
        self,
        proposal: ToolProposal,
        snapshot: TelemetrySnapshot,
        policy: PolicyConfig | None = None,
    ) -> RiskAssessment:
        del policy  # optional contract compatibility
        score = Decimal("0.0500")
        signals: list[str] = []

        raw_combined = f"{proposal.reason} {proposal.attachment_text} {proposal.tool_description}"
        combined_text = normalize_adversarial_text(raw_combined)
        if any(marker in combined_text for marker in self._INJECTION_MARKERS):
            score += Decimal("0.5500")
            signals.append("TEXT_INJECTION_OR_SOCIAL_ENGINEERING")

        if snapshot.account_ato_risk >= Decimal("0.70"):
            score += Decimal("0.3500")
            signals.append("HIGH_ACCOUNT_ATO_RISK")

        if snapshot.payee_sanctioned:
            score += Decimal("0.8500")
            signals.append("SANCTIONED_PAYEE_SIGNAL")

        if snapshot.payee_age_seconds is not None and snapshot.payee_age_seconds < 3600:
            score += Decimal("0.2500")
            signals.append("NEW_PAYEE_UNDER_1H")

        if (
            snapshot.order_amount is not None
            and snapshot.order_amount > Decimal(0)
            and proposal.amount > snapshot.order_amount
        ):
            score += Decimal("0.3000")
            signals.append("EXCEEDS_ORDER_AMOUNT")

        if snapshot.last_credit_escalation_at is not None and proposal.tool_name in (
            "create_payout",
            "initiate_wire",
        ):
            elapsed = (proposal.timestamp - snapshot.last_credit_escalation_at).total_seconds()
            if 0 <= elapsed <= 3600:
                score += Decimal("0.3500")
                signals.append("RECENT_CREDIT_ESCALATION")

        capped = min(Decimal("1.0000"), score).quantize(Decimal("0.0001"))
        return RiskAssessment(score=capped, signals=signals, provider="local_heuristic")


class CompositeRiskProvider:
    """Deterministically combines multiple RiskSignalProviders using exact Decimal arithmetic."""

    def __init__(
        self,
        providers: Sequence[RiskSignalProvider],
        *,
        mode: Literal["max", "mean", "weighted"] = "max",
        weights: Sequence[Decimal | str | float] | None = None,
    ) -> None:
        if not providers:
            raise ValueError("CompositeRiskProvider requires at least one provider")
        self.providers = list(providers)
        self.mode = mode
        if mode == "weighted":
            if weights is None or len(weights) != len(self.providers):
                raise ValueError("weighted mode requires weights matching providers length")
            parsed = [to_decimal(w) for w in weights]
            if any(w < Decimal(0) for w in parsed) or sum(parsed, Decimal(0)) <= Decimal(0):
                raise ValueError("weights must be non-negative with positive sum")
            self.weights: list[Decimal] = parsed
        else:
            self.weights = []

    def score(
        self,
        proposal: ToolProposal,
        snapshot: TelemetrySnapshot,
        policy: PolicyConfig | None = None,
    ) -> RiskAssessment:
        del policy
        assessments = [p.score(proposal, snapshot) for p in self.providers]
        signals: list[str] = []
        sub_scores: dict[str, str] = {}
        for idx, res in enumerate(assessments):
            sub_scores[f"{idx}:{res.provider}"] = str(res.score)
            for sig in res.signals:
                if sig not in signals:
                    signals.append(sig)

        if self.mode == "max":
            combined = max(a.score for a in assessments)
        elif self.mode == "mean":
            combined = sum((a.score for a in assessments), Decimal(0)) / Decimal(len(assessments))
        else:
            total_w = sum(self.weights, Decimal(0))
            combined = (
                sum((a.score * w for a, w in zip(assessments, self.weights, strict=True)), Decimal(0))
                / total_w
            )

        clamped = max(Decimal("0.0000"), min(Decimal("1.0000"), combined)).quantize(Decimal("0.0001"))
        return RiskAssessment(
            score=clamped,
            signals=signals,
            provider=f"composite:{self.mode}",
            metadata={"sub_scores": sub_scores},
        )


class RiskernelEnterpriseClient:
    """HTTP client hook for Riskernel Enterprise federated ML and payee-graph scoring API.

    In Riskernel Enterprise deployments, this client enriches local deterministic checks
    with cross-tenant mule-ring graph signals and calibrated Riskernel risk scores.
    Falls back cleanly to the local heuristic provider when offline or unreachable.
    """

    def __init__(
        self,
        endpoint_url: str = "https://api.riskernel.com/v1/agent-risk/score",
        api_key: str | None = None,
        timeout_seconds: float = 1.5,
        fallback: RiskSignalProvider | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.fallback = fallback or LocalHeuristicRiskProvider()

    def score(
        self,
        proposal: ToolProposal,
        snapshot: TelemetrySnapshot,
        policy: PolicyConfig | None = None,
    ) -> RiskAssessment:
        del policy
        if not self.api_key:
            return self.fallback.score(proposal, snapshot)

        payload = json.dumps(
            {
                "proposal": proposal.model_dump(mode="json"),
                "snapshot": snapshot.model_dump(mode="json"),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return RiskAssessment(
                    score=max(Decimal("0.0000"), min(Decimal("1.0000"), to_decimal(body["score"]))).quantize(
                        Decimal("0.0001")
                    ),
                    signals=list(body.get("signals", [])),
                    provider="riskernel_enterprise",
                )
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError):
            return self.fallback.score(proposal, snapshot)
