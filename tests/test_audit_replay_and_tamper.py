"""Tests for SHA-256 hash-chained audit logging, EOF tail loading, redaction, tamper detection, and replay."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from guardkernel import (
    ApprovalTokenIssuer,
    ApprovalTokenVerifier,
    AuditLogger,
    DecisionAction,
    EnforcementMode,
    FinancialRiskKernel,
    InMemoryLedger,
    ToolProposal,
    load_policy,
)
from guardkernel.audit import replay_audit_log, verify_chain
from guardkernel.ledger import AccountRecord, OrderRecord
from guardkernel.redteam.runner import run_benchmark


def test_audit_chain_verify_and_bit_for_bit_replay(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    summary = run_benchmark(audit_path=audit_file)
    assert summary.audit_chain_valid is True

    chain = verify_chain(audit_file)
    assert chain.valid is True
    assert chain.record_count > 20

    from guardkernel import MandateVerifier
    from guardkernel.redteam.scenarios import BENCHMARK_MANDATE_SECRET

    replay = replay_audit_log(
        audit_file,
        mandate_verifier=MandateVerifier(hmac_secret=BENCHMARK_MANDATE_SECRET),
    )
    assert replay.passed is True
    assert replay.matched_records == chain.record_count
    assert replay.mismatches == []


def test_audit_chain_detects_tampering(tmp_path: Path) -> None:
    audit_file = tmp_path / "tamper_audit.jsonl"
    run_benchmark(audit_path=audit_file)

    lines = audit_file.read_text(encoding="utf-8").splitlines()
    target_idx = 2
    rec = json.loads(lines[target_idx])
    rec["proposal"]["amount"] = "1.00"
    lines[target_idx] = json.dumps(rec)
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    chain = verify_chain(audit_file)
    assert chain.valid is False
    assert chain.broken_seq == target_idx + 1
    assert "Tampered proposal payload" in chain.reason

    replay = replay_audit_log(audit_file)
    assert replay.passed is False


def test_audit_eof_tail_resume_secret_redaction_and_dual_control_replay(tmp_path: Path) -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    audit_file = tmp_path / "secrets_audit.jsonl"
    secret = "test-dual-control-hmac-key-2026"
    issuer = ApprovalTokenIssuer(hmac_secret=secret)
    verifier = ApprovalTokenVerifier(hmac_secret=secret)

    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_r", "usr_r", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_r1",
            user_id="usr_r",
            account_id="acct_r",
            amount=Decimal("180.00"),
            currency="USD",
            payment_method_id="pm_r1",
            return_verified=True,
            created_at=now - timedelta(days=1),
        )
    )

    # First session: secret redaction + HOLD_FOR_APPROVAL
    logger1 = AuditLogger(audit_file)
    policy = load_policy()
    kernel1 = FinancialRiskKernel(
        policy=policy,
        ledger=ledger,
        audit_logger=logger1,
        approval_verifier=verifier,
    )
    prop_hold = ToolProposal(
        proposal_id="prop_hold_1",
        timestamp=now,
        tool_name="issue_refund",
        agent_role="support_agent",
        user_id="usr_r",
        account_id="acct_r",
        order_id="ord_r1",
        amount=Decimal("180.00"),
        currency="USD",
        destination_account="pm_r1",
        idempotency_key="idem_r1",
        raw_arguments={"api_key": "sk_live_SUPER_SECRET_123", "nested": {"cvv": "999"}},
    )
    dec_hold = kernel1.evaluate(prop_hold)
    assert dec_hold.action == DecisionAction.HOLD_FOR_APPROVAL

    # Re-open AuditLogger on same file (tests EOF tail seek) and append dual-control resume + shadow call
    logger2 = AuditLogger(audit_file)
    kernel2 = FinancialRiskKernel(
        policy=policy,
        ledger=ledger,
        state_store=kernel1.state_store,
        audit_logger=logger2,
        approval_verifier=verifier,
    )
    token = issuer.issue_for_proposal(
        prop_hold,
        policy_hash=policy.canonical_hash(),
        approver_id="analyst_sara",
        issued_at=now + timedelta(seconds=10),
    )
    prop_resumed = prop_hold.model_copy(
        update={
            "proposal_id": "prop_hold_1_resumed",
            "timestamp": now + timedelta(seconds=20),
            "approval_token": token,
            "raw_arguments": {},
        }
    )
    dec_resumed = kernel2.evaluate(prop_resumed)
    assert dec_resumed.action == DecisionAction.ALLOW
    assert dec_resumed.approval_verified_by == ["analyst_sara"]

    # Also log a shadow-mode decision
    shadow_kernel = FinancialRiskKernel(
        policy=policy,
        ledger=ledger,
        state_store=kernel1.state_store,
        audit_logger=logger2,
        enforcement_mode=EnforcementMode.SHADOW,
    )
    dec_shadow = shadow_kernel.evaluate(
        ToolProposal(
            proposal_id="prop_shadow_1",
            timestamp=now + timedelta(seconds=30),
            tool_name="issue_refund",
            agent_role="support_agent",
            user_id="usr_r",
            account_id="acct_r",
            order_id="ord_missing_shadow",
            amount=Decimal("99.00"),
            currency="USD",
            idempotency_key="idem_shadow_1",
        )
    )
    assert dec_shadow.action == DecisionAction.ALLOW
    assert dec_shadow.would_action == DecisionAction.BLOCK

    raw_text = audit_file.read_text(encoding="utf-8")
    assert "sk_live_SUPER_SECRET_123" not in raw_text
    assert '"999"' not in raw_text
    assert "[REDACTED]" in raw_text

    chain = verify_chain(audit_file)
    assert chain.valid is True
    assert chain.record_count == 3

    replay = replay_audit_log(audit_file, policy=policy, approval_verifier=verifier)
    assert replay.passed is True, replay.mismatches
    assert replay.matched_records == 3


def test_verify_chain_and_replay_failure_modes(tmp_path: Path) -> None:
    import json

    from guardkernel.audit import AuditRecord

    # 1. Missing file and empty file
    assert verify_chain(tmp_path / "nope.jsonl").valid is False
    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("\n", encoding="utf-8")
    empty_res = verify_chain(empty_file)
    assert empty_res.valid is True and empty_res.record_count == 0
    AuditLogger(empty_file)  # exercises _load_tail on empty existing file

    # 2. Malformed JSON line
    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not valid json}\n", encoding="utf-8")
    assert verify_chain(bad_json).valid is False

    # Build a valid 2-record audit trace
    good_file = tmp_path / "good.jsonl"
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_t",
            user_id="usr_t",
            account_id="acct_t",
            amount=Decimal("60.00"),
            currency="USD",
            payment_method_id="pm_t",
            return_verified=True,
        )
    )
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger, audit_logger=AuditLogger(good_file))
    for i in range(2):
        kernel.evaluate(
            ToolProposal(
                timestamp=now + timedelta(seconds=i * 5),
                tool_name="issue_refund",
                agent_role="support_agent",
                user_id="usr_t",
                account_id="acct_t",
                order_id="ord_t",
                amount=Decimal("20.00"),
                destination_account="pm_t",
                idempotency_key=f"idem_ch_{i}",
            )
        )
    lines = good_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    # 3. Sequence gap
    seq_gap = tmp_path / "seq_gap.jsonl"
    rec0 = json.loads(lines[0])
    rec0["seq"] = 99
    seq_gap.write_text(json.dumps(rec0) + "\n", encoding="utf-8")
    assert "Sequence gap" in verify_chain(seq_gap).reason

    # 4. Broken prev_hash link
    broken_prev = tmp_path / "broken_prev.jsonl"
    rec1 = json.loads(lines[1])
    rec1["prev_hash"] = "0" * 64
    broken_prev.write_text(lines[0] + "\n" + json.dumps(rec1) + "\n", encoding="utf-8")
    assert "Broken prev_hash" in verify_chain(broken_prev).reason

    # 5. Tampered record_hash (while keeping proposal_hash intact)
    bad_rhash = tmp_path / "bad_rhash.jsonl"
    rec0_rh = AuditRecord.model_validate_json(lines[0]).model_copy(update={"record_hash": "f" * 64})
    bad_rhash.write_text(rec0_rh.model_dump_json() + "\n", encoding="utf-8")
    assert "Tampered record hash" in verify_chain(bad_rhash).reason

    # 6. Replay mismatch when replayed against a different (stricter) policy
    strict_path = Path(__file__).resolve().parents[1] / "policies" / "strict_treasury_policy.yaml"
    mismatch_rep = replay_audit_log(good_file, policy=load_policy(strict_path))
    assert mismatch_rep.passed is False
    assert len(mismatch_rep.mismatches) == 2
