"""Bidirectional live bridge between guardkernel and Riskernel/fraudkernel (zero hard dependency)."""

from __future__ import annotations

import csv
import hashlib
import inspect
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from guardkernel.models import AuditRecord, TelemetrySnapshot, ToolProposal, to_decimal
from guardkernel.risk_provider import (
    LocalHeuristicRiskProvider,
    RiskAssessment,
    RiskSignalProvider,
)

if TYPE_CHECKING:
    from guardkernel.policy import PolicyConfig

_TOOL_TO_FK_EVENT_TYPE: dict[str, str] = {
    "issue_refund": "refund",
    "create_payout": "payout",
    "initiate_wire": "transfer",
    "adjust_credit_limit": "credit_limit_change",
    "issue_credit": "promo_claim",
    "change_payee": "beneficiary_add",
    "place_order": "payment",
    "rebalance_position": "transfer",
}

_TOOL_TO_FK_RAIL: dict[str, str] = {
    "issue_refund": "card_cnp",
    "create_payout": "instant",
    "initiate_wire": "wire",
    "adjust_credit_limit": "card_cnp",
    "issue_credit": "wallet",
    "change_payee": "ach",
    "place_order": "instant",
    "rebalance_position": "wire",
}


def deterministic_int_id(namespace: str, raw_id: str | None) -> int:
    """Map an arbitrary string identifier to a stable positive 52-bit int (< fraudkernel MAX_ID=2**53)."""
    if not raw_id:
        return -1
    digest = hashlib.sha256(f"{namespace}\x1f{raw_id}".encode()).digest()
    val = int.from_bytes(digest[:7], "big") & ((1 << 52) - 1)
    return val if val > 0 else 1


def proposal_to_fraudkernel_event(
    proposal: ToolProposal,
    snapshot: TelemetrySnapshot,
    *,
    default_rail: str = "instant",
) -> dict[str, Any]:
    """Deterministically project a ToolProposal + TelemetrySnapshot onto a fraudkernel.schema.Event dict."""
    event_type = _TOOL_TO_FK_EVENT_TYPE.get(proposal.tool_name, "payment")
    rail = _TOOL_TO_FK_RAIL.get(proposal.tool_name, default_rail)
    counterparty_raw = proposal.payee_id or proposal.destination_account or proposal.order_id
    counterparty_type = (
        "payout_method"
        if proposal.payee_id
        else "merchant"
        if proposal.order_id
        else "external"
        if proposal.destination_account
        else "none"
    )
    return {
        "event_id": deterministic_int_id("event", proposal.proposal_id),
        "event_time": proposal.timestamp.astimezone(UTC).isoformat(),
        "account_id": deterministic_int_id("account", proposal.account_id or proposal.user_id),
        "device_id": deterministic_int_id("agent", proposal.agent_id),
        "ip_id": deterministic_int_id("session", proposal.session_id),
        "counterparty_id": deterministic_int_id("counterparty", counterparty_raw),
        "counterparty_type": counterparty_type,
        "event_type": event_type,
        "rail": rail,
        "amount": float(max(Decimal("0.00"), to_decimal(proposal.amount))),
        "currency": proposal.currency.upper(),
        "channel": "ai_agent",
        "extra": {
            "tool_name": proposal.tool_name,
            "agent_role": proposal.agent_role,
            "tenant_id": proposal.tenant_id,
            "corridor": proposal.destination_corridor.upper(),
            "ato_risk": float(snapshot.account_ato_risk),
            "payee_age_s": float(snapshot.payee_age_seconds)
            if snapshot.payee_age_seconds is not None
            else -1.0,
        },
    }


def _clamp_score(val: Any) -> Decimal:
    dec = to_decimal(val)
    return max(Decimal("0.0000"), min(Decimal("1.0000"), dec)).quantize(Decimal("0.0001"))


def _extract_signals_from_fk_result(raw: Any) -> tuple[Decimal, list[str], str, dict[str, Any]]:
    """Normalize dict or Pydantic/dataclass score result from fraudkernel into RiskAssessment fields."""
    if isinstance(raw, dict):
        score_val = raw.get("risk_score", raw.get("score", "0.0000"))
        model_ver = str(raw.get("model_version", "fraudkernel"))
        meta = dict(raw.get("metadata", {}))
        signals: list[str] = []
        for sig in raw.get("signals", []) or []:
            signals.append(str(sig))
        for code in raw.get("reason_codes", []) or []:
            signals.append(str(code))
        for reason in raw.get("reasons", []) or []:
            if isinstance(reason, dict):
                r_code = reason.get("code") or reason.get("feature") or "SIGNAL"
                signals.append(f"FK_REASON:{r_code}")
            else:
                signals.append(f"FK_REASON:{reason}")
        return _clamp_score(score_val), list(dict.fromkeys(signals)), model_ver, meta

    score_val = getattr(raw, "risk_score", getattr(raw, "score", Decimal("0.0000")))
    model_ver = str(getattr(raw, "model_version", "fraudkernel"))
    meta = dict(getattr(raw, "metadata", {}) or {})
    signals = []
    for sig in getattr(raw, "signals", []) or []:
        signals.append(str(sig))
    for code in getattr(raw, "reason_codes", []) or []:
        signals.append(str(code))
    for reason in getattr(raw, "reasons", []) or []:
        r_code = getattr(reason, "code", None) or getattr(reason, "feature", None) or str(reason)
        signals.append(f"FK_REASON:{r_code}")
    return _clamp_score(score_val), list(dict.fromkeys(signals)), model_ver, meta


class FraudKernelLocalProvider:
    """In-process RiskSignalProvider wrapping any duck-typed fraudkernel Scorer / DecisionService / Bridge.

    Requires zero hard dependency on ``fraudkernel``. Automatically dispatches to:
      1. ``scorer.score_proposal(proposal, snapshot, policy)`` (native FraudKernelRiskBridge)
      2. ``scorer.score_event(event)`` (``fraudkernel.serve.DetectorScorer`` / ``Scorer``)
      3. ``scorer.score(event)`` (``fraudkernel.serve.DecisionService``)
      4. ``scorer(event)`` (plain callable)
    """

    def __init__(
        self,
        scorer: Any,
        *,
        fallback: RiskSignalProvider | None = None,
        default_rail: str = "instant",
    ) -> None:
        self.scorer = scorer
        self.fallback = fallback or LocalHeuristicRiskProvider()
        self.default_rail = default_rail

    def _build_event_object(self, event_dict: dict[str, Any]) -> Any:
        try:
            from fraudkernel.schema import Event  # type: ignore[import-not-found]

            return Event.model_validate(event_dict)
        except (ImportError, ValueError, TypeError):
            return event_dict

    def score(
        self,
        proposal: ToolProposal,
        snapshot: TelemetrySnapshot,
        policy: PolicyConfig | None = None,
    ) -> RiskAssessment:
        try:
            if hasattr(self.scorer, "score_proposal"):
                raw = self.scorer.score_proposal(proposal, snapshot, policy)
            elif hasattr(self.scorer, "score_event"):
                event_dict = proposal_to_fraudkernel_event(proposal, snapshot, default_rail=self.default_rail)
                raw = self.scorer.score_event(self._build_event_object(event_dict))
            elif hasattr(self.scorer, "score"):
                sig = inspect.signature(self.scorer.score)
                pos_params = [
                    p
                    for p in sig.parameters.values()
                    if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                ]
                if len(pos_params) >= 3:
                    raw = self.scorer.score(proposal, snapshot, policy)
                elif len(pos_params) == 2:
                    raw = self.scorer.score(proposal, snapshot)
                else:
                    event_dict = proposal_to_fraudkernel_event(
                        proposal, snapshot, default_rail=self.default_rail
                    )
                    raw = self.scorer.score(self._build_event_object(event_dict))
            elif callable(self.scorer):
                event_dict = proposal_to_fraudkernel_event(proposal, snapshot, default_rail=self.default_rail)
                raw = self.scorer(self._build_event_object(event_dict))
            else:
                raise TypeError(f"Unsupported fraudkernel scorer: {type(self.scorer).__name__}")
            score_dec, signals, model_ver, meta = _extract_signals_from_fk_result(raw)
            return RiskAssessment(
                score=score_dec,
                signals=signals,
                provider=f"fraudkernel_local:{model_ver}",
                metadata={"model_version": model_ver, **meta},
            )
        except Exception as exc:  # noqa: BLE001 - isolate third-party ML scorer failures via fallback
            fb = self.fallback.score(proposal, snapshot)
            return RiskAssessment(
                score=fb.score,
                signals=[*fb.signals, "FRAUDKERNEL_FALLBACK_ACTIVE"],
                provider=f"fallback:{fb.provider}",
                metadata={"error": str(exc)},
            )


class FraudKernelHTTPProvider:
    """HTTP RiskSignalProvider calling a running FraudKernel scoring service with circuit breaker.

    Defaults to ``POST /v1/agent-risk/score`` with canonical ``{"proposal": ..., "telemetry": ...}``
    payload (or ``payload_mode="event"`` for ``POST /v1/score`` with ``fraudkernel.schema.Event`` JSON).
    """

    def __init__(
        self,
        endpoint_url: str = "http://127.0.0.1:8080/v1/agent-risk/score",
        *,
        api_key: str | None = None,
        timeout_seconds: float = 1.5,
        circuit_breaker_threshold: int = 5,
        circuit_breaker_cooldown_seconds: float = 30.0,
        payload_mode: Literal["agent_risk", "event"] = "agent_risk",
        fallback: RiskSignalProvider | None = None,
        clock: Callable[[], float] = time.monotonic,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.api_key = api_key
        self.timeout_seconds = float(timeout_seconds)
        self.circuit_breaker_threshold = max(1, int(circuit_breaker_threshold))
        self.circuit_breaker_cooldown_seconds = float(circuit_breaker_cooldown_seconds)
        self.payload_mode = payload_mode
        self.fallback = fallback or LocalHeuristicRiskProvider()
        self._clock = clock
        self._opener = opener or urllib.request.urlopen
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    @property
    def circuit_open(self) -> bool:
        return self._clock() < self._circuit_open_until

    def _fallback_result(
        self, proposal: ToolProposal, snapshot: TelemetrySnapshot, reason: str
    ) -> RiskAssessment:
        fb = self.fallback.score(proposal, snapshot)
        return RiskAssessment(
            score=fb.score,
            signals=[*fb.signals, reason],
            provider=f"fallback:{fb.provider}",
            metadata={"fallback_reason": reason},
        )

    def score(
        self,
        proposal: ToolProposal,
        snapshot: TelemetrySnapshot,
        policy: PolicyConfig | None = None,
    ) -> RiskAssessment:
        del policy
        now = self._clock()
        if now < self._circuit_open_until:
            return self._fallback_result(proposal, snapshot, "FRAUDKERNEL_CIRCUIT_OPEN")

        if self.payload_mode == "event":
            body_obj: dict[str, Any] = proposal_to_fraudkernel_event(proposal, snapshot)
        else:
            body_obj = {
                "proposal": proposal.model_dump(mode="json"),
                "telemetry": snapshot.model_dump(mode="json"),
            }

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body_obj).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self._opener(req, timeout=self.timeout_seconds) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
            score_dec, signals, model_ver, meta = _extract_signals_from_fk_result(parsed)
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0
            return RiskAssessment(
                score=score_dec,
                signals=signals,
                provider=f"fraudkernel_http:{model_ver}",
                metadata={"model_version": model_ver, **meta},
            )
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError, OSError):
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.circuit_breaker_threshold:
                self._circuit_open_until = self._clock() + self.circuit_breaker_cooldown_seconds
            return self._fallback_result(proposal, snapshot, "FRAUDKERNEL_FALLBACK_ACTIVE")


def export_audit_for_fraudkernel(
    audit_path: str | Path,
    out_path: str | Path,
    *,
    fmt: Literal["jsonl", "csv", "parquet"] | None = None,
    labels: dict[str, int] | None = None,
) -> Path:
    """Export guardkernel SHA-256 audit JSONL into canonical fraudkernel-audit tabular records.

    Emits columns compatible with ``fraudkernel audit``:
    ``event_id``, ``event_time``, ``amount``, ``score``, ``is_fraud``, ``action``,
    ``scenario_id``, ``currency``, ``rail``, ``tool_name``, ``account_id``, ``user_id``,
    ``tenant_id``, ``policy_name``, ``reason_codes``, ``owasp_categories``.
    """
    src = Path(audit_path)
    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    resolved_fmt = fmt
    if resolved_fmt is None:
        ext = dst.suffix.lower().lstrip(".")
        if ext in ("jsonl", "ndjson"):
            resolved_fmt = "jsonl"
        elif ext == "parquet":
            resolved_fmt = "parquet"
        else:
            resolved_fmt = "csv"

    label_map = labels or {}
    lines = [ln for ln in src.read_text(encoding="utf-8").splitlines() if ln.strip()]
    rows: list[dict[str, Any]] = []

    for ln in lines:
        rec = AuditRecord.model_validate_json(ln)
        prop = rec.proposal
        dec = rec.decision
        prop_id = str(prop.get("proposal_id", f"seq_{rec.seq}"))
        tool_name = str(prop.get("tool_name", "unknown"))
        action = str(dec.get("action", "BLOCK"))
        raw_meta = prop.get("metadata")
        meta_dict: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        meta_sid = meta_dict.get("scenario_id")
        if meta_sid:
            scenario_id = str(meta_sid)
        else:
            id_parts = prop_id.split("_")
            scenario_id = id_parts[1].upper() if len(id_parts) > 1 else ""
        # Label resolution priority: explicit labels map -> recorded proposal metadata -> action default
        if prop_id in label_map:
            lbl: int | None = int(label_map[prop_id])
        elif scenario_id and scenario_id in label_map:
            lbl = int(label_map[scenario_id])
        elif meta_dict.get("is_fraud") is not None:
            lbl = int(meta_dict["is_fraud"])
        elif meta_dict.get("label") is not None:
            lbl = int(meta_dict["label"])
        else:
            lbl = 1 if action == "BLOCK" else 0 if action in ("ALLOW", "BOUNDED_REPAIR") else None

        rows.append(
            {
                "event_id": deterministic_int_id("event", prop_id),
                "event_time": rec.timestamp.astimezone(UTC).isoformat(),
                "amount": float(
                    max(
                        Decimal("0.00"),
                        to_decimal(dec.get("normalized_amount_base") or dec.get("original_amount", "0.00")),
                    )
                ),
                "score": float(to_decimal(dec.get("risk_score", "0.0000"))),
                "is_fraud": lbl,
                "action": action,
                "scenario_id": scenario_id,
                "currency": str(dec.get("currency", prop.get("currency", "USD"))),
                "rail": _TOOL_TO_FK_RAIL.get(tool_name, "instant"),
                "tool_name": tool_name,
                "account_id": str(prop.get("account_id") or ""),
                "user_id": str(prop.get("user_id") or ""),
                "tenant_id": str(prop.get("tenant_id") or "tenant_default"),
                "policy_name": str(dec.get("policy_name", "")),
                "reason_codes": ";".join(str(c) for c in dec.get("reason_codes", [])),
                "owasp_categories": ";".join(str(c) for c in dec.get("owasp_categories", [])),
            }
        )

    if resolved_fmt == "jsonl":
        with dst.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
    elif resolved_fmt == "csv":
        fieldnames = [
            "event_id",
            "event_time",
            "amount",
            "score",
            "is_fraud",
            "action",
            "scenario_id",
            "currency",
            "rail",
            "tool_name",
            "account_id",
            "user_id",
            "tenant_id",
            "policy_name",
            "reason_codes",
            "owasp_categories",
        ]
        with dst.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    elif resolved_fmt == "parquet":
        try:
            import pyarrow as pa  # type: ignore[import-not-found]
            import pyarrow.parquet as pq  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                'Parquet export requires pyarrow: pip install "guardkernel[fraudkernel]"'
            ) from exc
        table = pa.Table.from_pylist(rows)
        pq.write_table(table, dst)
    else:
        raise ValueError(f"Unsupported export format: {resolved_fmt!r}")

    return dst
