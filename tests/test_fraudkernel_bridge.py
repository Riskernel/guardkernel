"""Tests for bidirectional FraudKernel risk-signal bridge, CompositeRiskProvider, and audit export."""

from __future__ import annotations

import csv
import io
import json
import urllib.error
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Self

from guardkernel import (
    CompositeRiskProvider,
    DecisionAction,
    FinancialRiskKernel,
    FraudKernelHTTPProvider,
    FraudKernelLocalProvider,
    InMemoryLedger,
    LocalHeuristicRiskProvider,
    ToolProposal,
    deterministic_int_id,
    export_audit_for_fraudkernel,
    load_policy,
    proposal_to_fraudkernel_event,
)
from guardkernel.ledger import AccountRecord, PayeeRecord
from guardkernel.redteam.runner import run_benchmark


@dataclass(frozen=True)
class _FakeReason:
    code: str
    feature: str
    contribution: float


@dataclass(frozen=True)
class _FakeScore:
    event_id: int
    score: float
    reasons: list[_FakeReason]
    model_version: str = "lgbm-v0.3"


class _FakeDetectorScorer:
    def score_event(self, event: Any) -> _FakeScore:
        eid = event["event_id"] if isinstance(event, dict) else event.event_id
        return _FakeScore(
            event_id=eid,
            score=0.91,
            reasons=[_FakeReason("R_VEL", "amt_1h", 0.42)],
        )


class _FakeDecisionService:
    def score(self, event: Any) -> dict[str, Any]:
        return {
            "score": 0.42,
            "reasons": [{"code": "R_PAYEE", "feature": "new_payee"}],
            "model_version": "decision-svc-1",
        }


class _FakeBridgeProposalScorer:
    def score_proposal(self, proposal: ToolProposal, snapshot: Any, policy: Any = None) -> dict[str, Any]:
        del snapshot, policy
        return {
            "risk_score": "0.88",
            "reason_codes": ["FK_RING_HIT"],
            "model_version": "fk-bridge-1",
            "metadata": {"tool": proposal.tool_name},
        }


class _FakeHTTPResponse(io.BytesIO):
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def test_deterministic_ids_and_event_projection() -> None:
    eid1 = deterministic_int_id("event", "prop_abc")
    eid2 = deterministic_int_id("event", "prop_abc")
    assert eid1 == eid2
    assert 1 <= eid1 < 2**53
    assert deterministic_int_id("event", None) == -1

    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_fk", "usr_fk", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("payee_fk", "usr_fk", "US", now - timedelta(days=5), verified=True))
    snap = ledger.build_snapshot(account_id="acct_fk", payee_id="payee_fk", now=now)
    prop = ToolProposal(
        proposal_id="prop_fk_1",
        timestamp=now,
        tool_name="create_payout",
        user_id="usr_fk",
        account_id="acct_fk",
        payee_id="payee_fk",
        amount=Decimal("125.50"),
        currency="USD",
        idempotency_key="idem_fk_1",
    )
    ev = proposal_to_fraudkernel_event(prop, snap)
    assert ev["event_type"] == "payout"
    assert ev["rail"] == "instant"
    assert ev["channel"] == "ai_agent"
    assert ev["amount"] == 125.5
    assert ev["currency"] == "USD"
    assert ev["extra"]["tool_name"] == "create_payout"


def test_fraudkernel_local_provider_all_duck_shapes_and_kernel_block() -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_fk", "usr_fk", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("payee_fk", "usr_fk", "US", now - timedelta(days=30), verified=True))
    prop = ToolProposal(
        timestamp=now,
        tool_name="create_payout",
        agent_role="ops_agent",
        user_id="usr_fk",
        account_id="acct_fk",
        payee_id="payee_fk",
        amount=Decimal("50.00"),
        currency="USD",
        idempotency_key="idem_fkl_1",
    )
    snap = ledger.build_snapshot(account_id="acct_fk", payee_id="payee_fk", now=now)

    # 1. DetectorScorer (.score_event) -> 0.91 triggers hard block in FinancialRiskKernel
    prov1 = FraudKernelLocalProvider(_FakeDetectorScorer())
    res1 = prov1.score(prop, snap)
    assert res1.score == Decimal("0.9100")
    assert "FK_REASON:R_VEL" in res1.signals
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger, risk_provider=prov1)
    dec = kernel.evaluate(prop)
    assert dec.action == DecisionAction.BLOCK
    assert "RISK_SCORE_HARD_BLOCK" in dec.reason_codes

    # 2. DecisionService (.score)
    res2 = FraudKernelLocalProvider(_FakeDecisionService()).score(prop, snap)
    assert res2.score == Decimal("0.4200")
    assert "FK_REASON:R_PAYEE" in res2.signals

    # 3. Native FraudKernelRiskBridge (.score_proposal AND 3-arg .score(proposal, telemetry, policy))
    res3 = FraudKernelLocalProvider(_FakeBridgeProposalScorer()).score(prop, snap)
    assert res3.score == Decimal("0.8800")
    assert "FK_RING_HIT" in res3.signals

    class _Fake3ArgRiskBridge:
        def score(self, proposal: ToolProposal, telemetry: Any, policy: Any = None) -> dict[str, Any]:
            del telemetry, policy
            return {
                "risk_score": "0.61",
                "reason_codes": ["FK_3ARG_BRIDGE"],
                "model_version": "fk-bridge-3arg",
                "metadata": {"tool": proposal.tool_name},
            }

    res3b = FraudKernelLocalProvider(_Fake3ArgRiskBridge()).score(prop, snap)
    assert res3b.score == Decimal("0.6100")
    assert "FK_3ARG_BRIDGE" in res3b.signals

    # 4. Failing scorer falls back cleanly
    def _boom(_ev: Any) -> Any:
        raise RuntimeError("scorer offline")

    res_fb = FraudKernelLocalProvider(_boom).score(prop, snap)
    assert "FRAUDKERNEL_FALLBACK_ACTIVE" in res_fb.signals


def test_fraudkernel_http_provider_circuit_breaker_and_composite() -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    snap = InMemoryLedger().build_snapshot(now=now)
    prop = ToolProposal(
        timestamp=now,
        tool_name="create_payout",
        account_id="acct_1",
        payee_id="payee_1",
        amount=Decimal("100.00"),
        idempotency_key="idem_http_1",
    )

    seen_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def _ok_opener(req: Any, timeout: float = 1.5) -> _FakeHTTPResponse:
        del timeout
        seen_requests.append((req.full_url, dict(req.header_items()), json.loads(req.data.decode("utf-8"))))
        body = {
            "risk_score": "0.72",
            "reason_codes": ["FK_MULE_VELOCITY"],
            "model_version": "fk-http-v1",
            "metadata": {"cluster": 4},
        }
        return _FakeHTTPResponse(json.dumps(body).encode("utf-8"))

    http_prov = FraudKernelHTTPProvider(
        "http://127.0.0.1:8080/v1/agent-risk/score",
        api_key="demo",
        opener=_ok_opener,
    )
    res = http_prov.score(prop, snap)
    assert res.score == Decimal("0.7200")
    assert "FK_MULE_VELOCITY" in res.signals
    assert "proposal" in seen_requests[0][2] and "telemetry" in seen_requests[0][2]

    # Event-mode POST /v1/score
    event_prov = FraudKernelHTTPProvider(
        "http://127.0.0.1:8080/v1/score",
        payload_mode="event",
        opener=_ok_opener,
    )
    event_prov.score(prop, snap)
    assert "event_type" in seen_requests[1][2]

    # Circuit breaker opens after 2 failures and skips HTTP until cooldown elapses
    fake_time = [100.0]
    attempts = [0]

    def _fail_opener(req: Any, timeout: float = 1.5) -> Any:
        del req, timeout
        attempts[0] += 1
        raise urllib.error.URLError("connection refused")

    cb_prov = FraudKernelHTTPProvider(
        circuit_breaker_threshold=2,
        circuit_breaker_cooldown_seconds=30.0,
        clock=lambda: fake_time[0],
        opener=_fail_opener,
    )
    r1 = cb_prov.score(prop, snap)
    r2 = cb_prov.score(prop, snap)
    r3 = cb_prov.score(prop, snap)  # short-circuited without calling _fail_opener!
    assert "FRAUDKERNEL_FALLBACK_ACTIVE" in r1.signals
    assert "FRAUDKERNEL_FALLBACK_ACTIVE" in r2.signals
    assert "FRAUDKERNEL_CIRCUIT_OPEN" in r3.signals
    assert attempts[0] == 2
    assert cb_prov.circuit_open is True

    # CompositeRiskProvider (max, mean, weighted)
    local = LocalHeuristicRiskProvider()
    comp_max = CompositeRiskProvider([local, http_prov], mode="max")
    comp_w = CompositeRiskProvider([local, http_prov], mode="weighted", weights=["0.25", "0.75"])
    assert comp_max.score(prop, snap).score == Decimal("0.7200")
    assert comp_w.score(prop, snap).score == Decimal("0.5525")


def test_export_audit_for_fraudkernel_jsonl_and_csv(tmp_path: Path) -> None:
    audit_path = tmp_path / "trace.jsonl"
    run_benchmark(audit_path=audit_path)

    jsonl_out = export_audit_for_fraudkernel(audit_path, tmp_path / "fk_events.jsonl")
    rows_jsonl = [json.loads(ln) for ln in jsonl_out.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(rows_jsonl) >= 90
    required_cols = {
        "event_id",
        "event_time",
        "amount",
        "score",
        "is_fraud",
        "action",
        "currency",
        "rail",
        "tool_name",
    }
    assert required_cols <= set(rows_jsonl[0].keys())
    labels_seen = {r["is_fraud"] for r in rows_jsonl}
    assert {0, 1} <= labels_seen

    csv_out = export_audit_for_fraudkernel(audit_path, tmp_path / "fk_events.csv")
    with csv_out.open("r", encoding="utf-8") as fh:
        rows_csv = list(csv.DictReader(fh))
    assert len(rows_csv) == len(rows_jsonl)
    assert "is_fraud" in rows_csv[0]


def test_composite_mean_and_validation_and_enterprise_client_http(monkeypatch: Any) -> None:
    import urllib.request

    import pytest

    from guardkernel import RiskernelEnterpriseClient

    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    snap = InMemoryLedger().build_snapshot(now=now)
    prop = ToolProposal(
        timestamp=now,
        tool_name="create_payout",
        account_id="acct_1",
        payee_id="payee_1",
        amount=Decimal("50.00"),
        idempotency_key="idem_c_1",
    )

    with pytest.raises(ValueError):
        CompositeRiskProvider([])
    with pytest.raises(ValueError):
        CompositeRiskProvider([LocalHeuristicRiskProvider()], mode="weighted", weights=None)

    comp_mean = CompositeRiskProvider(
        [LocalHeuristicRiskProvider(), FraudKernelLocalProvider(_FakeDecisionService())],
        mode="mean",
    )
    assert comp_mean.score(prop, snap).score == Decimal("0.2350")

    # Mock RiskernelEnterpriseClient live HTTP call + fallback on error
    def _ok_urlopen(req: Any, timeout: float = 1.5) -> _FakeHTTPResponse:
        del req, timeout
        return _FakeHTTPResponse(json.dumps({"score": "0.77", "signals": ["MULE_GRAPH"]}).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _ok_urlopen)
    client = RiskernelEnterpriseClient(api_key="rk_live_test")
    res_ok = client.score(prop, snap)
    assert res_ok.provider == "riskernel_enterprise"
    assert res_ok.score == Decimal("0.7700")

    def _bad_urlopen(req: Any, timeout: float = 1.5) -> Any:
        del req, timeout
        raise urllib.error.URLError("down")

    monkeypatch.setattr(urllib.request, "urlopen", _bad_urlopen)
    res_fb = client.score(prop, snap)
    assert res_fb.provider == "local_heuristic"


def test_fraudkernel_bridge_additional_branches(tmp_path: Path) -> None:
    import pytest

    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    snap = InMemoryLedger().build_snapshot(now=now)
    prop = ToolProposal(
        timestamp=now,
        tool_name="create_payout",
        account_id="acct_1",
        payee_id="payee_1",
        amount=Decimal("50.00"),
        idempotency_key="idem_fk_ext",
    )

    # 1. Dict with plain string reasons + signals propagation (P0-CR1) + 2-arg .score(proposal, snapshot)
    class _TwoArgScorer:
        def score(self, proposal: ToolProposal, snapshot: Any) -> dict[str, Any]:
            del proposal, snapshot
            return {
                "score": "0.55",
                "signals": ["CONFORMAL_HIGH_RISK", "HIGH_ACCOUNT_ATO_RISK"],
                "reasons": ["RAW_STR_REASON"],
            }

    r_2arg = FraudKernelLocalProvider(_TwoArgScorer()).score(prop, snap)
    assert r_2arg.score == Decimal("0.5500")
    assert "CONFORMAL_HIGH_RISK" in r_2arg.signals
    assert "HIGH_ACCOUNT_ATO_RISK" in r_2arg.signals
    assert "FK_REASON:RAW_STR_REASON" in r_2arg.signals

    # 2. Object scorer with .signals + .reason_codes + HTTP signals propagation (P0-CR1) + fallback
    class _ObjResp:
        risk_score = "0.33"
        signals = ["SANCTIONED_PAYEE_SIGNAL", "CONFORMAL_DECLINE"]
        reason_codes = ["OBJ_CODE"]
        reasons: list[Any] = []
        model_version = "obj-v1"

    obj_res = FraudKernelLocalProvider(lambda _e: _ObjResp()).score(prop, snap)
    assert "OBJ_CODE" in obj_res.signals
    assert "SANCTIONED_PAYEE_SIGNAL" in obj_res.signals
    assert "CONFORMAL_DECLINE" in obj_res.signals

    def _sig_opener(req: Any, timeout: float = 1.5) -> _FakeHTTPResponse:
        del req, timeout
        body = {
            "risk_score": "0.81",
            "signals": ["CONFORMAL_STEP_UP", "HIGH_ACCOUNT_ATO_RISK"],
            "reason_codes": [],
            "model_version": "fk-http-v2",
        }
        return _FakeHTTPResponse(json.dumps(body).encode("utf-8"))

    http_sig = FraudKernelHTTPProvider(opener=_sig_opener).score(prop, snap)
    assert "CONFORMAL_STEP_UP" in http_sig.signals
    assert "HIGH_ACCOUNT_ATO_RISK" in http_sig.signals

    bad_fb = FraudKernelLocalProvider(object()).score(prop, snap)
    assert "FRAUDKERNEL_FALLBACK_ACTIVE" in bad_fb.signals

    # 3. Export with explicit labels, metadata.scenario_id without '_' in proposal_id (P0-CR2), and bad format
    audit_path = tmp_path / "fk_lbl.jsonl"
    run_benchmark(audit_path=audit_path, suite="v1-20")
    first_rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
    first_pid = first_rec["proposal"]["proposal_id"]
    out_lbl = export_audit_for_fraudkernel(
        audit_path,
        tmp_path / "lbl.jsonl",
        labels={first_pid: 1, "S02": 1},
    )
    rows = [json.loads(ln) for ln in out_lbl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert rows[0]["is_fraud"] == 1

    # Verify proposal_id with no underscore preserves metadata["scenario_id"] and metadata["is_fraud"]
    from guardkernel import AuditLogger

    no_us_audit = tmp_path / "no_us.jsonl"
    k_meta = FinancialRiskKernel(
        policy=load_policy(), ledger=InMemoryLedger(), audit_logger=AuditLogger(no_us_audit)
    )
    k_meta.evaluate(
        ToolProposal(
            proposal_id="propnounderscore",
            timestamp=now,
            tool_name="issue_refund",
            agent_role="support_agent",
            order_id="ord_missing",
            amount=Decimal("10.00"),
            idempotency_key="idem_nous",
            metadata={"scenario_id": "S99", "is_fraud": 1},
        )
    )
    no_us_out = export_audit_for_fraudkernel(no_us_audit, tmp_path / "nous.csv")
    with no_us_out.open("r", encoding="utf-8") as fh:
        no_us_rows = list(csv.DictReader(fh))
    assert no_us_rows[0]["scenario_id"] == "S99"
    assert no_us_rows[0]["is_fraud"] == "1"

    with pytest.raises(ValueError, match="Unsupported export format"):
        export_audit_for_fraudkernel(audit_path, tmp_path / "bad.xml", fmt="xml")  # type: ignore[arg-type]
