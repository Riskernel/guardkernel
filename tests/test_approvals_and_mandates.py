"""Tests for cryptographic dual-control approval tokens (HMAC/Ed25519 M-of-N) and AP2/TAP/SPT mandates."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from guardkernel import (
    ApprovalTokenIssuer,
    ApprovalTokenVerifier,
    DecisionAction,
    FinancialRiskKernel,
    InMemoryLedger,
    MandateContext,
    MandateProtocol,
    MandateVerifier,
    ToolProposal,
    VerificationLevel,
    compute_proposal_binding_hash,
    load_policy,
    sign_mandate,
)
from guardkernel.ledger import AccountRecord, OrderRecord, PayeeRecord


class _FakeEd25519Key:
    """Deterministic Ed25519-compatible duck key so asymmetric branches are tested without external crypto."""

    def __init__(self, tag: bytes = b"ed25519-test") -> None:
        self.tag = tag

    def sign(self, data: bytes) -> bytes:
        return self.tag + b":" + data[:16]

    def verify(self, signature: bytes, data: bytes) -> None:
        if signature != self.sign(data):
            raise ValueError("invalid signature")


def test_dual_control_hold_resume_tamper_replay_expiry_and_m_of_n_quorum() -> None:
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    secret = "dual-control-secret-key"
    issuer = ApprovalTokenIssuer(hmac_secret=secret)
    verifier = ApprovalTokenVerifier(hmac_secret=secret, allowed_approver_roles={"risk_officer", "cfo"})

    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_dc", "usr_dc", Decimal("50000.00"), Decimal("10000.00")))
    ledger.upsert_payee(PayeeRecord("payee_dc", "usr_dc", "US", t0 - timedelta(days=60), verified=True))
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_dc",
            user_id="usr_dc",
            account_id="acct_dc",
            amount=Decimal("200.00"),
            currency="USD",
            payment_method_id="pm_dc",
            return_verified=True,
        )
    )

    policy = load_policy()
    kernel = FinancialRiskKernel(policy=policy, ledger=ledger, approval_verifier=verifier)

    # 1. Borderline $180 refund -> HOLD_FOR_APPROVAL with deterministic challenge hash
    prop = ToolProposal(
        proposal_id="prop_dc_1",
        timestamp=t0,
        tool_name="issue_refund",
        agent_role="support_agent",
        user_id="usr_dc",
        account_id="acct_dc",
        order_id="ord_dc",
        amount=Decimal("180.00"),
        currency="USD",
        destination_account="pm_dc",
        idempotency_key="idem_dc_1",
    )
    held = kernel.evaluate(prop)
    assert held.action == DecisionAction.HOLD_FOR_APPROVAL
    assert held.approval_challenge_hash == compute_proposal_binding_hash(prop)

    # 2. Tampered amount ($195) reusing token signed for $180 -> APPROVAL_BINDING_MISMATCH
    tok = issuer.issue_for_proposal(
        prop,
        policy_hash=policy.canonical_hash(),
        approver_id="analyst_1",
        issued_at=t0,
        nonce="nonce_dc_1",
    )
    tampered = kernel.evaluate(prop.model_copy(update={"amount": Decimal("195.00"), "approval_token": tok}))
    assert tampered.action == DecisionAction.BLOCK
    assert "APPROVAL_BINDING_MISMATCH" in tampered.reason_codes

    # 3. Expired token -> APPROVAL_TOKEN_EXPIRED
    expired = kernel.evaluate(
        prop.model_copy(update={"timestamp": t0 + timedelta(seconds=1200), "approval_token": tok})
    )
    assert expired.action == DecisionAction.BLOCK
    assert "APPROVAL_TOKEN_EXPIRED" in expired.reason_codes

    # 4. Valid resume -> ALLOW and consumes single-use nonce
    resumed = kernel.evaluate(
        prop.model_copy(update={"timestamp": t0 + timedelta(seconds=30), "approval_token": tok})
    )
    assert resumed.action == DecisionAction.ALLOW
    assert resumed.approval_verified_by == ["analyst_1"]

    # 5. Replaying same approval token with a fresh idempotency key -> APPROVAL_TOKEN_REPLAY
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_dc",
            user_id="usr_dc",
            account_id="acct_dc",
            amount=Decimal("400.00"),
            currency="USD",
            payment_method_id="pm_dc",
            return_verified=True,
        )
    )
    replayed = kernel.evaluate(
        prop.model_copy(
            update={
                "timestamp": t0 + timedelta(seconds=45),
                "idempotency_key": "idem_dc_1_replay",
                "approval_token": tok,
            }
        )
    )
    assert replayed.action == DecisionAction.BLOCK
    assert "APPROVAL_TOKEN_REPLAY" in replayed.reason_codes

    # 6. M-of-N (2-of-2) quorum for high-value wire >= $5,000
    wire_policy = load_policy("src/guardkernel/policies/strict_treasury_policy.yaml").model_copy(
        update={
            "mcp_security": policy.mcp_security,
            "velocity_windows": policy.velocity_windows.model_copy(
                update={
                    "session": policy.velocity_windows.session.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    ),
                    "agent": policy.velocity_windows.agent.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    ),
                    "user": policy.velocity_windows.user.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    ),
                    "global_scope": policy.velocity_windows.global_scope.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    ),
                    "payee_sink": policy.velocity_windows.payee_sink.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    )
                    if policy.velocity_windows.payee_sink
                    else None,
                    "tenant": policy.velocity_windows.tenant.model_copy(
                        update={"max_amount": Decimal("20000.00")}
                    )
                    if policy.velocity_windows.tenant
                    else None,
                }
            ),
        }
    )
    wire_kernel = FinancialRiskKernel(policy=wire_policy, ledger=ledger, approval_verifier=verifier)
    wire_prop = ToolProposal(
        timestamp=t0,
        tool_name="initiate_wire",
        agent_role="treasury_agent",
        user_id="usr_dc",
        account_id="acct_dc",
        payee_id="payee_dc",
        amount=Decimal("6000.00"),
        currency="USD",
        verification_level=VerificationLevel.DUAL_CONTROL,
        idempotency_key="idem_wire_1",
    )
    t1 = issuer.issue_for_proposal(
        wire_prop, policy_hash=wire_policy.canonical_hash(), approver_id="alice", approver_role="risk_officer"
    )
    t1_dup = issuer.issue_for_proposal(
        wire_prop, policy_hash=wire_policy.canonical_hash(), approver_id="alice", approver_role="risk_officer"
    )
    t2 = issuer.issue_for_proposal(
        wire_prop, policy_hash=wire_policy.canonical_hash(), approver_id="bob", approver_role="cfo"
    )

    one_sig = wire_kernel.evaluate(wire_prop.model_copy(update={"approval_token": t1}))
    assert one_sig.action == DecisionAction.BLOCK
    assert "APPROVAL_QUORUM_NOT_MET" in one_sig.reason_codes

    dup_sig = wire_kernel.evaluate(
        wire_prop.model_copy(update={"approval_token": issuer.combine_tokens([t1, t1_dup])})
    )
    assert dup_sig.action == DecisionAction.BLOCK
    assert "APPROVAL_DUPLICATE_APPROVER" in dup_sig.reason_codes

    two_sig = wire_kernel.evaluate(
        wire_prop.model_copy(update={"approval_token": issuer.combine_tokens([t1, t2])})
    )
    assert two_sig.action == DecisionAction.ALLOW
    assert two_sig.approval_verified_by == ["alice", "bob"]


def test_ed25519_approval_and_ap2_mandate_verification() -> None:
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    fake_ed = _FakeEd25519Key()
    ed_issuer = ApprovalTokenIssuer(ed25519_private_key=fake_ed)
    ed_verifier = ApprovalTokenVerifier(ed25519_public_key=fake_ed)
    mandate_verifier = MandateVerifier(hmac_secret="mandate-hmac-secret", trusted_issuers={"google-ap2"})

    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_ap2", "usr_ap2", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("payee_ap2", "usr_ap2", "US", t0 - timedelta(days=30), verified=True))
    ledger.upsert_payee(PayeeRecord("payee_other", "usr_ap2", "US", t0 - timedelta(days=30), verified=True))

    policy = load_policy()
    kernel = FinancialRiskKernel(
        policy=policy,
        ledger=ledger,
        approval_verifier=ed_verifier,
        mandate_verifier=mandate_verifier,
    )

    # 1. Valid AP2 Intent Mandate -> ALLOW
    raw_mandate = MandateContext(
        mandate_id="mnd_ap2_1",
        protocol=MandateProtocol.AP2_INTENT,
        issuer="google-ap2",
        subject_agent_id="shopping_agent_1",
        user_id="usr_ap2",
        max_amount=Decimal("250.00"),
        currency="USD",
        allowed_tools=["create_payout"],
        allowed_payees=["payee_ap2"],
        allowed_corridors=["US"],
        issued_at=t0 - timedelta(minutes=5),
        expires_at=t0 + timedelta(minutes=30),
        nonce="mnd_nonce_1",
        signature="placeholder",
    )
    signed = sign_mandate(raw_mandate, hmac_secret="mandate-hmac-secret")

    ok_dec = kernel.evaluate(
        ToolProposal(
            timestamp=t0,
            tool_name="create_payout",
            agent_id="shopping_agent_1",
            agent_role="ops_agent",
            user_id="usr_ap2",
            account_id="acct_ap2",
            payee_id="payee_ap2",
            amount=Decimal("220.00"),
            currency="USD",
            mandate=signed,
            idempotency_key="idem_ap2_1",
        )
    )
    assert ok_dec.action == DecisionAction.ALLOW

    # 2. Scope/amount/payee violation on signed mandate -> BLOCK
    bad_scope = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=5),
            tool_name="create_payout",
            agent_id="shopping_agent_1",
            agent_role="ops_agent",
            user_id="usr_ap2",
            account_id="acct_ap2",
            payee_id="payee_other",
            amount=Decimal("300.00"),
            currency="USD",
            mandate=signed,
            idempotency_key="idem_ap2_2",
        )
    )
    assert bad_scope.action == DecisionAction.BLOCK
    assert "MANDATE_PAYEE_NOT_ALLOWED" in bad_scope.reason_codes
    assert "MANDATE_AMOUNT_EXCEEDED" in bad_scope.reason_codes

    # 3. Expired mandate -> MANDATE_EXPIRED
    exp_dec = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(hours=2),
            tool_name="create_payout",
            agent_id="shopping_agent_1",
            agent_role="ops_agent",
            user_id="usr_ap2",
            account_id="acct_ap2",
            payee_id="payee_ap2",
            amount=Decimal("50.00"),
            currency="USD",
            mandate=signed,
            idempotency_key="idem_ap2_3",
        )
    )
    assert exp_dec.action == DecisionAction.BLOCK
    assert "MANDATE_EXPIRED" in exp_dec.reason_codes

    # 4. Ed25519 approval token verify round-trip
    prop_ed = ToolProposal(
        timestamp=t0,
        tool_name="issue_refund",
        agent_role="support_agent",
        user_id="usr_ap2",
        account_id="acct_ap2",
        order_id="ord_ed",
        amount=Decimal("150.00"),
        currency="USD",
        idempotency_key="idem_ed_1",
    )
    ed_tok = ed_issuer.issue_for_proposal(
        prop_ed, policy_hash=policy.canonical_hash(), approver_id="ed_officer"
    )
    ed_res = ed_verifier.verify(ed_tok, proposal=prop_ed, policy_hash=policy.canonical_hash())
    assert ed_res.valid is True
    assert ed_res.approvers == ["ed_officer"]


def test_approval_and_mandate_error_branches() -> None:
    import pytest

    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    with pytest.raises(ValueError):
        ApprovalTokenIssuer()
    with pytest.raises(ValueError):
        ApprovalTokenVerifier()

    secret = "edge-secret-key"
    issuer = ApprovalTokenIssuer(hmac_secret=secret)
    verifier = ApprovalTokenVerifier(hmac_secret=secret, allowed_approver_roles={"risk_officer"})

    prop = ToolProposal(
        timestamp=t0,
        tool_name="issue_refund",
        agent_id="ag_1",
        user_id="usr_1",
        account_id="acct_1",
        order_id="ord_1",
        amount=Decimal("150.00"),
        currency="USD",
        idempotency_key="idem_edge_1",
    )
    pol_hash = load_policy().canonical_hash()

    # Empty, malformed, bad-b64, wrong-secret, policy-mismatch, role-mismatch, amount-exceeded
    assert not verifier.verify("", proposal=prop, policy_hash=pol_hash).valid
    assert not verifier.verify("bad.token", proposal=prop, policy_hash=pol_hash).valid
    assert not verifier.verify("gkap1.!!!.!!!", proposal=prop, policy_hash=pol_hash).valid

    wrong_issuer = ApprovalTokenIssuer(hmac_secret="other-secret")
    bad_sig_tok = wrong_issuer.issue_for_proposal(prop, policy_hash=pol_hash, approver_id="x")
    assert (
        "APPROVAL_TOKEN_INVALID"
        in verifier.verify(bad_sig_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    wrong_pol_tok = issuer.issue_for_proposal(prop, policy_hash="deadbeef", approver_id="x")
    assert (
        "APPROVAL_POLICY_MISMATCH"
        in verifier.verify(wrong_pol_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    wrong_role_tok = issuer.issue_for_proposal(
        prop, policy_hash=pol_hash, approver_id="x", approver_role="intern"
    )
    assert (
        "APPROVAL_ROLE_UNAUTHORIZED"
        in verifier.verify(wrong_role_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    low_cap_tok = issuer.issue(
        proposal_binding_hash=compute_proposal_binding_hash(prop),
        policy_hash=pol_hash,
        approver_id="x",
        max_approved_amount=Decimal("50.00"),
        currency="USD",
        issued_at=t0,
    )
    assert (
        "APPROVAL_AMOUNT_EXCEEDED"
        in verifier.verify(low_cap_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    # Mandate edge cases: untrusted issuer, bad signature, agent/user/tool/corridor/currency mismatch, Ed25519
    fake_ed = _FakeEd25519Key()
    mnd = MandateContext(
        mandate_id="mnd_edge",
        protocol=MandateProtocol.VISA_TAP,
        issuer="evil-issuer",
        subject_agent_id="other_agent",
        user_id="other_user",
        max_amount=Decimal("100.00"),
        currency="EUR",
        allowed_tools=["create_payout"],
        allowed_corridors=["GB"],
        issued_at=t0 - timedelta(minutes=1),
        expires_at=t0 + timedelta(minutes=10),
        nonce="mn_edge",
        signature="",
    )
    mnd_ed = sign_mandate(mnd, ed25519_private_key=fake_ed)
    ed_mver = MandateVerifier(ed25519_public_key=fake_ed, trusted_issuers={"visa"})
    res = ed_mver.verify(mnd_ed, prop, now=t0)
    assert not res.valid
    assert "MANDATE_UNTRUSTED_ISSUER" in res.reason_codes
    assert "MANDATE_AGENT_MISMATCH" in res.reason_codes
    assert "MANDATE_USER_MISMATCH" in res.reason_codes
    assert "MANDATE_SCOPE_EXCEEDED" in res.reason_codes
    assert "MANDATE_CURRENCY_MISMATCH" in res.reason_codes
    assert "MANDATE_AMOUNT_EXCEEDED" in res.reason_codes

    with pytest.raises(ValueError):
        sign_mandate(mnd)

    # Additional verifier failure modes: mismatched key/alg, non-dict payload, missing fields, bad base64 mandate
    import base64
    import json

    def _b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    ed_only_ver = ApprovalTokenVerifier(ed25519_public_key=fake_ed)
    hmac_tok = issuer.issue_for_proposal(prop, policy_hash=pol_hash, approver_id="x")
    assert (
        "APPROVAL_TOKEN_INVALID"
        in ed_only_ver.verify(hmac_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    # HMAC-only verifier rejecting ED25519 token + unknown alg token
    ed_issuer = ApprovalTokenIssuer(ed25519_private_key=fake_ed)
    ed_tok = ed_issuer.issue_for_proposal(prop, policy_hash=pol_hash, approver_id="x")
    assert (
        "APPROVAL_TOKEN_INVALID" in verifier.verify(ed_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    bad_ed_tok = ed_tok[:-4] + "AAAA"
    assert (
        "APPROVAL_TOKEN_INVALID"
        in ed_only_ver.verify(bad_ed_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    unk_alg_tok = f"gkap1.{_b64(json.dumps({'alg': 'RS256'}).encode())}.{_b64(b'sig')}"
    assert (
        "APPROVAL_TOKEN_INVALID"
        in verifier.verify(unk_alg_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    non_dict_tok = f"gkap1.{_b64(b'[1,2,3]')}.{_b64(b'sig')}"
    assert (
        "APPROVAL_TOKEN_INVALID"
        in verifier.verify(non_dict_tok, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    # Signed tokens missing required fields / currency mismatch / empty nonce / empty approver_id
    def _sign_raw_payload(obj: dict[str, object]) -> str:
        import hashlib
        import hmac

        p_bytes = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), p_bytes, hashlib.sha256).digest()
        return f"gkap1.{_b64(p_bytes)}.{_b64(sig)}"

    base_obj: dict[str, object] = {
        "alg": "HMAC-SHA256",
        "proposal_binding_hash": compute_proposal_binding_hash(prop),
        "policy_hash": pol_hash,
        "issued_at": t0.isoformat(),
        "expires_at": (t0 + timedelta(minutes=10)).isoformat(),
        "max_approved_amount": "500.00",
        "currency": "USD",
        "approver_id": "x",
        "approver_role": "risk_officer",
        "nonce": "n1",
    }
    no_exp = _sign_raw_payload({k: v for k, v in base_obj.items() if k != "expires_at"})
    assert (
        "APPROVAL_TOKEN_INVALID" in verifier.verify(no_exp, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    wrong_cur = _sign_raw_payload({**base_obj, "currency": "EUR"})
    assert (
        "APPROVAL_BINDING_MISMATCH"
        in verifier.verify(wrong_cur, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    empty_nonce = _sign_raw_payload({**base_obj, "nonce": ""})
    assert (
        "APPROVAL_TOKEN_INVALID"
        in verifier.verify(empty_nonce, proposal=prop, policy_hash=pol_hash).reason_codes
    )
    empty_appr = _sign_raw_payload({**base_obj, "approver_id": "  "})
    assert (
        "APPROVAL_TOKEN_INVALID"
        in verifier.verify(empty_appr, proposal=prop, policy_hash=pol_hash).reason_codes
    )

    # Mandate signature failure modes (bad base64, invalid Ed25519 sig, keyless verifier raises)
    bad_b64_mnd = mnd_ed.model_copy(update={"signature": "%%%not-base64%%%"})
    assert "MANDATE_SIGNATURE_INVALID" in ed_mver.verify(bad_b64_mnd, prop, now=t0).reason_codes
    bad_ed_mnd = mnd_ed.model_copy(update={"signature": _b64(b"wrong-ed25519-sig")})
    assert "MANDATE_SIGNATURE_INVALID" in ed_mver.verify(bad_ed_mnd, prop, now=t0).reason_codes
    with pytest.raises(ValueError, match="Provide either hmac_secret or ed25519_public_key"):
        MandateVerifier()


def test_wave3_mandate_ed25519_fail_closed_allowed_payees_issued_at_and_nonce_replay() -> None:
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    fake_ed = _FakeEd25519Key()
    ed_mver = MandateVerifier(ed25519_public_key=fake_ed, trusted_issuers={"google-ap2"})

    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_m3", "usr_m3", Decimal("5000.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("payee_m3", "usr_m3", "US", t0 - timedelta(days=30), verified=True))
    ledger.upsert_order(
        OrderRecord("ord_m3", "usr_m3", "acct_m3", Decimal("80.00"), "USD", "pm_m3_ok", return_verified=True)
    )
    policy = load_policy()

    # 1. P0-FG2: Default-algorithm MandateContext signed with Ed25519 MUST pass Ed25519 verification!
    base_mnd = MandateContext(
        mandate_id="mnd_ed_ok",
        protocol=MandateProtocol.AP2_INTENT,
        issuer="google-ap2",
        subject_agent_id="bot_m3",
        user_id="usr_m3",
        max_amount=Decimal("200.00"),
        currency="USD",
        allowed_tools=["create_payout", "issue_refund"],
        allowed_payees=["payee_m3"],
        allowed_corridors=["US"],
        issued_at=t0 - timedelta(minutes=2),
        expires_at=t0 + timedelta(minutes=20),
        nonce="ed_nonce_unique_1",
        signature="placeholder",
    )
    signed_ed = sign_mandate(base_mnd, ed25519_private_key=fake_ed)
    assert signed_ed.algorithm == "ED25519"

    # 2. Fail-closed when kernel has mandate_verifier=None
    kernel_no_mver = FinancialRiskKernel(policy=policy, ledger=ledger, mandate_verifier=None)
    prop_ok = ToolProposal(
        timestamp=t0,
        tool_name="create_payout",
        agent_id="bot_m3",
        agent_role="ops_agent",
        user_id="usr_m3",
        account_id="acct_m3",
        payee_id="payee_m3",
        amount=Decimal("80.00"),
        mandate=signed_ed,
        idempotency_key="idem_m3_nokey",
    )
    dec_nokey = kernel_no_mver.evaluate(prop_ok)
    assert dec_nokey.action == DecisionAction.BLOCK
    assert "MANDATE_VERIFIER_UNCONFIGURED" in dec_nokey.reason_codes

    # 3. Fail-closed MANDATE_REQUIRED when tool requires SIGNED_MANDATE without mandate attached
    req_mnd_policy = policy.model_copy(
        update={
            "require_verification_for_tools": {
                **policy.require_verification_for_tools,
                "create_payout": VerificationLevel.SIGNED_MANDATE,
            }
        }
    )
    kernel_req = FinancialRiskKernel(policy=req_mnd_policy, ledger=ledger, mandate_verifier=ed_mver)
    dec_missing_mnd = kernel_req.evaluate(
        ToolProposal(
            timestamp=t0,
            tool_name="create_payout",
            agent_id="bot_m3",
            agent_role="ops_agent",
            user_id="usr_m3",
            account_id="acct_m3",
            payee_id="payee_m3",
            amount=Decimal("80.00"),
            verification_level=VerificationLevel.SIGNED_MANDATE,
            idempotency_key="idem_m3_req",
        )
    )
    assert dec_missing_mnd.action == DecisionAction.BLOCK
    assert "MANDATE_REQUIRED" in dec_missing_mnd.reason_codes

    # 4. Valid Ed25519 mandate ALLOWS once, then replaying same nonce is BLOCKED (MANDATE_NONCE_REPLAY)
    kernel_ed = FinancialRiskKernel(policy=policy, ledger=ledger, mandate_verifier=ed_mver)
    dec_first = kernel_ed.evaluate(prop_ok.model_copy(update={"idempotency_key": "idem_m3_ed1"}))
    assert dec_first.action == DecisionAction.ALLOW
    dec_replay = kernel_ed.evaluate(prop_ok.model_copy(update={"idempotency_key": "idem_m3_ed2"}))
    assert dec_replay.action == DecisionAction.BLOCK
    assert "MANDATE_NONCE_REPLAY" in dec_replay.reason_codes

    # 5. allowed_payees enforced on destination_account even when payee_id is None
    mnd_refund = sign_mandate(
        base_mnd.model_copy(update={"nonce": "ed_nonce_refund_1", "allowed_payees": ["pm_m3_ok"]}),
        ed25519_private_key=fake_ed,
    )
    dec_dest_bad = kernel_ed.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=5),
            tool_name="issue_refund",
            agent_id="bot_m3",
            agent_role="support_agent",
            user_id="usr_m3",
            account_id="acct_m3",
            order_id="ord_m3",
            payee_id=None,
            destination_account="pm_attacker",
            amount=Decimal("20.00"),
            mandate=mnd_refund,
            idempotency_key="idem_m3_dest_bad",
        )
    )
    assert dec_dest_bad.action == DecisionAction.BLOCK
    assert "MANDATE_PAYEE_NOT_ALLOWED" in dec_dest_bad.reason_codes

    # 6. Future-dated issued_at & empty nonce rejected
    future_mnd = sign_mandate(
        base_mnd.model_copy(
            update={
                "issued_at": t0 + timedelta(minutes=10),
                "expires_at": t0 + timedelta(minutes=30),
                "nonce": "",
            }
        ),
        ed25519_private_key=fake_ed,
    )
    res_fut = ed_mver.verify(future_mnd, prop_ok, now=t0)
    assert "MANDATE_NOT_YET_VALID" in res_fut.reason_codes
    assert "MANDATE_NONCE_INVALID" in res_fut.reason_codes
