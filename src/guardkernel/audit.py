"""SHA-256 hash-chained JSONL audit logging, EOF tail loading, PII redaction, verification, and replay."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from guardkernel.approvals import ApprovalTokenVerifier, MandateVerifier
from guardkernel.ledger import AccountRecord, InMemoryLedger, OrderRecord, PayeeRecord
from guardkernel.models import (
    AuditRecord,
    EnforcementMode,
    GateDecision,
    TelemetrySnapshot,
    ToolProposal,
)
from guardkernel.policy import PolicyConfig, load_policy
from guardkernel.state_store import InMemoryStateStore, VelocityEvent

GENESIS_HASH = "0" * 64

DEFAULT_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "api_secret",
        "authorization",
        "card_number",
        "cvc",
        "cvv",
        "full_card_number",
        "pan",
        "password",
        "pin",
        "private_key",
        "secret",
        "ssn",
        "wire_auth_secret",
    }
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _redact_mapping(obj: Any, redacted_keys: frozenset[str], depth: int = 0) -> Any:
    if depth > 16:
        return obj
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in redacted_keys:
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_mapping(v, redacted_keys, depth + 1)
        return out
    if isinstance(obj, list):
        return [_redact_mapping(item, redacted_keys, depth + 1) for item in obj]
    return obj


def _read_last_nonempty_line(path: Path) -> str | None:
    """Read the last non-empty UTF-8 line by seeking backwards from EOF (O(1) memory)."""
    size = path.stat().st_size
    if size == 0:
        return None
    chunk_size = 4096
    with path.open("rb") as fh:
        pos = size
        buf = b""
        while pos > 0:
            read_len = min(chunk_size, pos)
            pos -= read_len
            fh.seek(pos, os.SEEK_SET)
            buf = fh.read(read_len) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) > 1 or (pos == 0 and lines):
                return lines[-1].decode("utf-8")
    return None


def compute_proposal_hash(proposal_dict: dict[str, Any]) -> str:
    """Compute SHA-256 hash of a serialized ToolProposal."""
    return hashlib.sha256(_canonical_json(proposal_dict).encode("utf-8")).hexdigest()


def compute_record_hash(
    *,
    seq: int,
    timestamp_iso: str,
    proposal_hash: str,
    policy_hash: str,
    proposal: dict[str, Any],
    decision: dict[str, Any],
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 chain hash over all record fields."""
    material = _canonical_json(
        {
            "seq": seq,
            "timestamp": timestamp_iso,
            "proposal_hash": proposal_hash,
            "policy_hash": policy_hash,
            "proposal": proposal,
            "decision": decision,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of verifying a SHA-256 hash-chained audit JSONL file."""

    valid: bool
    record_count: int
    broken_seq: int | None = None
    reason: str = "Chain verified"


@dataclass(frozen=True)
class ReplayReport:
    """Bit-for-bit deterministic replay verification summary."""

    total_records: int
    matched_records: int
    mismatches: list[str]

    @property
    def passed(self) -> bool:
        return len(self.mismatches) == 0


class AuditLogger:
    """Append-only thread-safe SHA-256 hash-chained JSONL audit logger with secret redaction."""

    def __init__(
        self,
        path: str | Path,
        *,
        redact_secrets: bool = True,
        redacted_keys: set[str] | frozenset[str] | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._redact_secrets = redact_secrets
        self._redacted_keys = (
            frozenset(k.lower() for k in redacted_keys)
            if redacted_keys is not None
            else DEFAULT_REDACTED_KEYS
        )
        self._lock = threading.RLock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._load_tail()

    def _load_tail(self) -> None:
        if not self.path.exists():
            return
        last_line = _read_last_nonempty_line(self.path)
        if not last_line:
            return
        last = AuditRecord.model_validate_json(last_line)
        self._seq = last.seq
        self._prev_hash = last.record_hash

    def append(
        self,
        proposal: ToolProposal,
        decision: GateDecision,
        snapshot: TelemetrySnapshot | None = None,
        ledger_context: dict[str, Any] | None = None,
    ) -> AuditRecord:
        """Append a single tamper-evident record to the JSONL audit log."""
        with self._lock:
            self._seq += 1
            ts = decision.timestamp.astimezone(UTC)
            ts_iso = ts.isoformat()
            proposal_dict = proposal.model_dump(mode="json")
            if self._redact_secrets:
                proposal_dict["raw_arguments"] = _redact_mapping(
                    proposal_dict.get("raw_arguments", {}), self._redacted_keys
                )
                proposal_dict["metadata"] = _redact_mapping(
                    proposal_dict.get("metadata", {}), self._redacted_keys
                )
            decision_dict = decision.model_dump(mode="json")
            if self._redact_secrets and decision_dict.get("repaired_arguments") is not None:
                decision_dict["repaired_arguments"] = _redact_mapping(
                    decision_dict["repaired_arguments"], self._redacted_keys
                )
            if snapshot is not None or ledger_context is not None:
                decision_dict = {
                    **decision_dict,
                    "_replay_context": {
                        "snapshot": snapshot.model_dump(mode="json") if snapshot else None,
                        "ledger_context": ledger_context or {},
                    },
                }
            p_hash = compute_proposal_hash(proposal_dict)
            r_hash = compute_record_hash(
                seq=self._seq,
                timestamp_iso=ts_iso,
                proposal_hash=p_hash,
                policy_hash=decision.policy_hash,
                proposal=proposal_dict,
                decision=decision_dict,
                prev_hash=self._prev_hash,
            )
            record = AuditRecord(
                seq=self._seq,
                timestamp=ts,
                proposal_hash=p_hash,
                policy_hash=decision.policy_hash,
                proposal=proposal_dict,
                decision=decision_dict,
                prev_hash=self._prev_hash,
                record_hash=r_hash,
            )
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(record.model_dump_json() + "\n")
            self._prev_hash = r_hash
            return record


def verify_chain(path: str | Path) -> ChainVerificationResult:
    """Verify full SHA-256 hash chain integrity across an audit JSONL file."""
    target = Path(path)
    if not target.exists():
        return ChainVerificationResult(
            valid=False, record_count=0, broken_seq=None, reason=f"File not found: {target}"
        )

    lines = [ln for ln in target.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return ChainVerificationResult(
            valid=True, record_count=0, broken_seq=None, reason="Empty audit log (0 records)"
        )

    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines, start=1):
        try:
            rec = AuditRecord.model_validate_json(line)
        except (ValidationError, ValueError) as exc:
            return ChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                broken_seq=idx,
                reason=f"Malformed audit record at line {idx}: {exc}",
            )

        if rec.seq != idx:
            return ChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                broken_seq=idx,
                reason=f"Sequence gap at line {idx}: expected seq={idx}, got seq={rec.seq}",
            )
        if rec.prev_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                broken_seq=idx,
                reason=f"Broken prev_hash link at seq={idx}",
            )

        expected_p_hash = compute_proposal_hash(rec.proposal)
        if rec.proposal_hash != expected_p_hash:
            return ChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                broken_seq=idx,
                reason=f"Tampered proposal payload at seq={idx}",
            )

        ts_iso = rec.timestamp.astimezone(UTC).isoformat()
        expected_r_hash = compute_record_hash(
            seq=rec.seq,
            timestamp_iso=ts_iso,
            proposal_hash=rec.proposal_hash,
            policy_hash=rec.policy_hash,
            proposal=rec.proposal,
            decision=rec.decision,
            prev_hash=rec.prev_hash,
        )
        if rec.record_hash != expected_r_hash:
            return ChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                broken_seq=idx,
                reason=f"Tampered record hash at seq={idx}",
            )

        expected_prev = rec.record_hash

    return ChainVerificationResult(
        valid=True,
        record_count=len(lines),
        broken_seq=None,
        reason=f"Verified {len(lines)} hash-chained records (SHA-256 OK)",
    )


def restore_replay_context(
    ledger: InMemoryLedger,
    state_store: InMemoryStateStore,
    proposal: ToolProposal,
    replay_ctx: dict[str, Any],
) -> None:
    """Hydrate an isolated replay ledger & state_store from a recorded _replay_context snapshot."""
    snap_data = replay_ctx.get("snapshot")
    l_ctx = replay_ctx.get("ledger_context", {})

    if snap_data is not None:
        snap = TelemetrySnapshot.model_validate(snap_data)
        if l_ctx.get("order_exists") and proposal.order_id:
            ledger.upsert_order(
                OrderRecord(
                    order_id=proposal.order_id,
                    user_id=l_ctx.get("order_user_id") or snap.order_owner_user_id or proposal.user_id,
                    account_id=snap.account_id or proposal.account_id or "acct_replay",
                    amount=snap.order_amount or Decimal("0.00"),
                    currency=snap.order_currency or proposal.currency,
                    payment_method_id=snap.original_payment_method or "pm_replay",
                    refunded_amount=snap.already_refunded,
                    return_verified=snap.return_verified,
                    dispute_open=bool(l_ctx.get("order_dispute_open", False)),
                    tenant_id=str(l_ctx.get("order_tenant_id") or snap.tenant_id or proposal.tenant_id),
                    state_version=int(l_ctx.get("order_state_version") or snap.state_version or 1),
                )
            )
        if l_ctx.get("account_exists") and (snap.account_id or proposal.account_id):
            acct_id = snap.account_id or proposal.account_id or "acct_replay"
            ledger.upsert_account(
                AccountRecord(
                    account_id=acct_id,
                    user_id=l_ctx.get("account_user_id") or snap.account_owner_user_id or proposal.user_id,
                    balance=snap.account_balance,
                    credit_limit=snap.credit_limit,
                    currency=str(l_ctx.get("account_currency") or proposal.currency),
                    ato_risk_score=snap.account_ato_risk,
                    last_credit_escalation_at=snap.last_credit_escalation_at,
                    tenant_id=str(l_ctx.get("account_tenant_id") or snap.tenant_id or proposal.tenant_id),
                    frozen=bool(l_ctx.get("account_frozen", snap.account_frozen)),
                    state_version=int(l_ctx.get("account_state_version") or snap.state_version or 1),
                )
            )
        if l_ctx.get("payee_exists") and proposal.payee_id:
            age_sec = snap.payee_age_seconds or 0
            ledger.upsert_payee(
                PayeeRecord(
                    payee_id=proposal.payee_id,
                    user_id=l_ctx.get("payee_user_id") or snap.payee_owner_user_id or proposal.user_id,
                    corridor=str(
                        l_ctx.get("payee_corridor") or snap.payee_corridor or proposal.destination_corridor
                    ),
                    added_at=proposal.timestamp - timedelta(seconds=age_sec),
                    verified=bool(l_ctx.get("payee_verified", True)),
                    tenant_id=str(l_ctx.get("payee_tenant_id") or snap.tenant_id or proposal.tenant_id),
                    sanctioned=bool(l_ctx.get("payee_sanctioned", snap.payee_sanctioned)),
                )
            )

    if "pinned_tool_hash" in l_ctx:
        pinned_hash = l_ctx["pinned_tool_hash"]
        if pinned_hash:
            state_store.set_pinned_tool_hash(proposal.tool_name, str(pinned_hash))
        else:
            state_store.clear_pinned_tool_hash(proposal.tool_name)

    for prior_key in l_ctx.get("seeded_idempotency_keys", []):
        state_store.mark_idempotency_key(prior_key, "seeded", proposal.timestamp)
    for prior in l_ctx.get("seeded_events", []):
        state_store.record_event(
            VelocityEvent(
                timestamp=datetime.fromisoformat(prior["timestamp"]),
                session_id=prior["session_id"],
                agent_id=prior["agent_id"],
                user_id=prior["user_id"],
                payee_id=prior.get("payee_id"),
                is_new_payee=bool(prior.get("is_new_payee", False)),
                tool_name=prior["tool_name"],
                amount=Decimal(str(prior["amount"])),
                tenant_id=str(prior.get("tenant_id", "tenant_default")),
                parent_trace_id=prior.get("parent_trace_id"),
                is_hold=bool(prior.get("is_hold", False)),
                normalized_amount_base=(
                    Decimal(str(prior["normalized_amount_base"]))
                    if prior.get("normalized_amount_base") is not None
                    else None
                ),
            )
        )


def replay_audit_log(
    path: str | Path,
    policy: PolicyConfig | None = None,
    *,
    approval_verifier: ApprovalTokenVerifier | None = None,
    mandate_verifier: MandateVerifier | None = None,
) -> ReplayReport:
    """Deterministically replay every record in an audit JSONL log and assert bit-for-bit parity."""
    from guardkernel.kernel import FinancialRiskKernel

    target = Path(path)
    chain_status = verify_chain(target)
    if not chain_status.valid:
        return ReplayReport(
            total_records=chain_status.record_count,
            matched_records=0,
            mismatches=[f"Chain verification failed: {chain_status.reason}"],
        )

    lines = [ln for ln in target.read_text(encoding="utf-8").splitlines() if ln.strip()]
    active_policy = policy or load_policy()
    ledger = InMemoryLedger()
    state_store = InMemoryStateStore()

    mismatches: list[str] = []
    matched = 0

    for idx, line in enumerate(lines, start=1):
        rec = AuditRecord.model_validate_json(line)
        proposal = ToolProposal.model_validate(rec.proposal)
        recorded_action = rec.decision["action"]
        recorded_would = rec.decision.get("would_action")
        recorded_approved = rec.decision.get("approved_amount")
        recorded_reasons = rec.decision.get("reason_codes", [])
        recorded_policy_hash = rec.policy_hash

        replay_ctx = rec.decision.get("_replay_context", {})
        l_ctx = replay_ctx.get("ledger_context", {})
        restore_replay_context(ledger, state_store, proposal, replay_ctx)

        mode_raw = l_ctx.get("enforcement_mode", rec.decision.get("enforcement_mode", "enforce"))
        kernel = FinancialRiskKernel(
            policy=active_policy,
            ledger=ledger,
            state_store=state_store,
            audit_logger=None,
            approval_verifier=approval_verifier,
            mandate_verifier=mandate_verifier,
            enforcement_mode=EnforcementMode(mode_raw),
        )
        replayed = kernel.evaluate(proposal, commit=True)

        replayed_approved = str(replayed.approved_amount) if replayed.approved_amount is not None else None
        recorded_approved_str = (
            str(Decimal(str(recorded_approved))) if recorded_approved is not None else None
        )
        replayed_would = replayed.would_action.value if replayed.would_action else None

        if (
            replayed.action.value != recorded_action
            or replayed_would != recorded_would
            or replayed_approved != recorded_approved_str
            or replayed.reason_codes != recorded_reasons
            or replayed.policy_hash != recorded_policy_hash
        ):
            mismatches.append(
                f"seq={idx} ({proposal.proposal_id}): "
                f"recorded=({recorded_action}, would={recorded_would}, {recorded_approved_str}, {recorded_reasons}) "
                f"!= replayed=({replayed.action.value}, would={replayed_would}, {replayed_approved}, {replayed.reason_codes})"
            )
        else:
            matched += 1

    return ReplayReport(
        total_records=len(lines),
        matched_records=matched,
        mismatches=mismatches,
    )
