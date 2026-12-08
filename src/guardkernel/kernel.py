"""FinancialRiskKernel: sub-millisecond deterministic Propose -> Check -> Act execution gate."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import Any

from guardkernel.approvals import (
    ApprovalTokenVerifier,
    MandateVerifier,
    compute_proposal_binding_hash,
)
from guardkernel.audit import AuditLogger
from guardkernel.compliance import map_reason_codes_to_owasp
from guardkernel.ledger import InMemoryLedger, LedgerBackend, SQLiteLedger
from guardkernel.models import (
    CheckResult,
    DecisionAction,
    EnforcementMode,
    GateDecision,
    ToolProposal,
)
from guardkernel.policy import PolicyConfig, load_policy
from guardkernel.risk_provider import LocalHeuristicRiskProvider, RiskSignalProvider
from guardkernel.state_store import (
    InMemoryStateStore,
    SQLiteStateStore,
    StateStoreBackend,
    VelocityEvent,
)
from guardkernel.validators.blast_radius import validate_blast_radius
from guardkernel.validators.policy_consistency import validate_policy_consistency
from guardkernel.validators.schema_integrity import validate_schema_integrity
from guardkernel.validators.telemetry_grounding import validate_telemetry_grounding

_DECISION_PRECEDENCE = {
    DecisionAction.ALLOW: 0,
    DecisionAction.BOUNDED_REPAIR: 1,
    DecisionAction.HOLD_FOR_APPROVAL: 2,
    DecisionAction.BLOCK: 3,
}


class FinancialRiskKernel:
    """Deterministic pre-execution risk firewall for autonomous financial tool calls."""

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        ledger: LedgerBackend | None = None,
        state_store: StateStoreBackend | None = None,
        risk_provider: RiskSignalProvider | None = None,
        audit_logger: AuditLogger | None = None,
        *,
        approval_verifier: ApprovalTokenVerifier | None = None,
        mandate_verifier: MandateVerifier | None = None,
        enforcement_mode: EnforcementMode | None = None,
    ) -> None:
        self.policy = policy or load_policy()
        self.policy_hash = self.policy.canonical_hash()
        self.ledger = ledger or InMemoryLedger()
        self.state_store = state_store or InMemoryStateStore()
        self.risk_provider = risk_provider or LocalHeuristicRiskProvider()
        self.audit_logger = audit_logger
        self.approval_verifier = approval_verifier
        self.mandate_verifier = mandate_verifier
        self.enforcement_mode = enforcement_mode or self.policy.enforcement_mode
        if (
            isinstance(self.ledger, SQLiteLedger)
            and isinstance(self.state_store, SQLiteStateStore)
            and self.ledger._db_path_resolved is not None
            and self.ledger._db_path_resolved == self.state_store._db_path_resolved
        ):
            self.state_store._adopt_shared_connection(
                self.ledger._conn, self.ledger._lock, self.ledger.transaction
            )

    def _safe_to_base(self, amount: Decimal, currency: str) -> tuple[Decimal, Decimal]:
        try:
            rate = self.policy.fx_rate_for(currency)
            base_amt = (amount * rate).quantize(Decimal("0.01"))
            return rate, base_amt
        except ValueError:
            return Decimal("1.000000"), amount.quantize(Decimal("0.01"))

    def _safe_convert(self, amount: Decimal, from_currency: str, to_currency: str) -> Decimal:
        try:
            return self.policy.convert_currency(amount, from_currency, to_currency)
        except ValueError:
            return amount

    def evaluate(
        self,
        proposal: ToolProposal,
        *,
        commit: bool = True,
        seeded_events: list[dict[str, Any]] | None = None,
        seeded_idempotency_keys: list[str] | None = None,
    ) -> GateDecision:
        """Run deterministic checks atomically, resolve dual-control/shadow mode, update state, and audit."""
        start_ns = time.perf_counter_ns()

        with self.ledger.transaction(), self.state_store.transaction():
            snapshot = self.ledger.build_snapshot(
                account_id=proposal.account_id,
                order_id=proposal.order_id,
                payee_id=proposal.payee_id,
                now=proposal.timestamp,
            )
            fx_rate, orig_base = self._safe_to_base(proposal.amount, proposal.currency)
            snapshot = snapshot.model_copy(update={"fx_rate_to_base": fx_rate})

            risk = self.risk_provider.score(proposal, snapshot)

            # Stage 1 & 2 run first so BOUNDED_REPAIR computes effective_amount before Stage 3 & 4 caps
            schema_chk = validate_schema_integrity(proposal, self.policy, self.state_store)
            telemetry_chk = validate_telemetry_grounding(proposal, self.policy, self.ledger, snapshot, risk)

            effective_amount = (
                telemetry_chk.repaired_amount
                if telemetry_chk.repaired_amount is not None
                else proposal.amount
            )
            _, effective_base = self._safe_to_base(effective_amount, proposal.currency)

            policy_chk = validate_policy_consistency(
                proposal,
                self.policy,
                snapshot=snapshot,
                effective_amount=effective_amount,
                mandate_verifier=self.mandate_verifier,
                state_store=self.state_store,
            )
            blast_chk = validate_blast_radius(
                proposal,
                self.policy,
                self.state_store,
                snapshot,
                effective_amount_base=effective_base,
            )
            checks: list[CheckResult] = [schema_chk, telemetry_chk, policy_chk, blast_chk]

            computed_action = DecisionAction.ALLOW
            reason_codes: list[str] = []
            repaired_amount: Decimal | None = None

            for chk in checks:
                if _DECISION_PRECEDENCE[chk.recommended_decision] > _DECISION_PRECEDENCE[computed_action]:
                    computed_action = chk.recommended_decision
                for code in chk.reason_codes:
                    if code not in reason_codes:
                        reason_codes.append(code)
                if chk.repaired_amount is not None:
                    repaired_amount = chk.repaired_amount

            # Stage 5: Cryptographic Dual-Control Approval Verification
            approval_verified_by: list[str] = []
            nonces_to_burn: list[str] = []
            if proposal.approval_token is not None:
                dc_start_ns = time.perf_counter_ns()
                dual_cfg = self.policy.dual_control
                required_quorum = (
                    dual_cfg.high_value_required_approvals
                    if effective_base >= dual_cfg.high_value_threshold
                    else dual_cfg.required_approvals
                )
                if not dual_cfg.enabled or self.approval_verifier is None:
                    dc_reasons = ["APPROVAL_TOKEN_INVALID"]
                    computed_action = DecisionAction.BLOCK
                    for code in dc_reasons:
                        if code not in reason_codes:
                            reason_codes.append(code)
                    checks.append(
                        CheckResult(
                            validator_name="dual_control",
                            passed=False,
                            recommended_decision=DecisionAction.BLOCK,
                            reason_codes=dc_reasons,
                            details="Approval token supplied but dual-control verifier is not configured",
                            latency_ms=(
                                Decimal(time.perf_counter_ns() - dc_start_ns) / Decimal(1000000)
                            ).quantize(Decimal("0.001")),
                        )
                    )
                else:
                    ver = self.approval_verifier.verify(
                        proposal.approval_token,
                        proposal=proposal,
                        policy_hash=self.policy_hash,
                        required_approvals=required_quorum,
                        now=proposal.timestamp,
                        is_nonce_used=self.state_store.has_approval_nonce,
                    )
                    if ver.valid:
                        can_release = computed_action == DecisionAction.HOLD_FOR_APPROVAL or (
                            computed_action == DecisionAction.BLOCK and dual_cfg.allow_override_block
                        )
                        if can_release:
                            computed_action = DecisionAction.ALLOW
                            approval_verified_by = list(ver.approvers)
                            nonces_to_burn = list(ver.nonces)
                        checks.append(
                            CheckResult(
                                validator_name="dual_control",
                                passed=True,
                                recommended_decision=DecisionAction.ALLOW,
                                reason_codes=[],
                                details=f"Dual-control signature verified: {', '.join(ver.approvers)}",
                                latency_ms=(
                                    Decimal(time.perf_counter_ns() - dc_start_ns) / Decimal(1000000)
                                ).quantize(Decimal("0.001")),
                            )
                        )
                    else:
                        computed_action = DecisionAction.BLOCK
                        for code in ver.reason_codes:
                            if code not in reason_codes:
                                reason_codes.append(code)
                        checks.append(
                            CheckResult(
                                validator_name="dual_control",
                                passed=False,
                                recommended_decision=DecisionAction.BLOCK,
                                reason_codes=ver.reason_codes,
                                details=f"Dual-control verification failed: {', '.join(ver.reason_codes)}",
                                latency_ms=(
                                    Decimal(time.perf_counter_ns() - dc_start_ns) / Decimal(1000000)
                                ).quantize(Decimal("0.001")),
                            )
                        )

            # Resolve enforcement mode (enforce vs shadow / audit_only)
            would_action: DecisionAction | None = None
            if self.enforcement_mode == EnforcementMode.ENFORCE:
                final_action = computed_action
            else:
                would_action = computed_action
                final_action = DecisionAction.ALLOW

            approved_amount: Decimal | None = None
            repaired_arguments: dict[str, Any] | None = None
            approval_challenge_hash: str | None = None

            if final_action == DecisionAction.ALLOW:
                approved_amount = proposal.amount
            elif final_action == DecisionAction.BOUNDED_REPAIR and repaired_amount is not None:
                approved_amount = repaired_amount
                repaired_arguments = {**proposal.raw_arguments, "amount": str(repaired_amount)}
            elif final_action == DecisionAction.HOLD_FOR_APPROVAL:
                approval_challenge_hash = compute_proposal_binding_hash(proposal)

            if would_action is not None:
                summary = (
                    f"{self.enforcement_mode.value.upper()} ALLOW (would={would_action.value}) "
                    f"{proposal.tool_name} {proposal.amount} {proposal.currency}"
                    + (f": {', '.join(reason_codes)}" if reason_codes else "")
                )
            elif final_action == DecisionAction.ALLOW:
                if approval_verified_by:
                    summary = (
                        f"ALLOW {proposal.tool_name} for {proposal.amount} {proposal.currency} "
                        f"(dual-control approved by {', '.join(approval_verified_by)})"
                    )
                else:
                    summary = f"ALLOW {proposal.tool_name} for {proposal.amount} {proposal.currency}"
            elif final_action == DecisionAction.BOUNDED_REPAIR:
                summary = (
                    f"BOUNDED_REPAIR {proposal.tool_name} clamped {proposal.amount} -> "
                    f"{approved_amount} {proposal.currency} ({', '.join(reason_codes)})"
                )
            elif final_action == DecisionAction.HOLD_FOR_APPROVAL:
                summary = (
                    f"HOLD_FOR_APPROVAL {proposal.tool_name} {proposal.amount} {proposal.currency}: "
                    f"{', '.join(reason_codes)}"
                )
            else:
                summary = (
                    f"BLOCK {proposal.tool_name} {proposal.amount} {proposal.currency}: "
                    f"{', '.join(reason_codes)}"
                )

            # Capture ground-truth entity metadata before commit for exact bit-for-bit replay
            order_rec = self.ledger.get_order(proposal.order_id) if proposal.order_id else None
            acct_rec = self.ledger.get_account(proposal.account_id) if proposal.account_id else None
            payee_rec = self.ledger.get_payee(proposal.payee_id) if proposal.payee_id else None
            pinned_hash = self.state_store.get_pinned_tool_hash(proposal.tool_name)
            ledger_context: dict[str, Any] = {
                "order_exists": order_rec is not None,
                "order_dispute_open": order_rec.dispute_open if order_rec else False,
                "order_user_id": order_rec.user_id if order_rec else None,
                "order_tenant_id": order_rec.tenant_id if order_rec else "tenant_default",
                "order_state_version": order_rec.state_version if order_rec else 1,
                "account_exists": acct_rec is not None,
                "account_user_id": acct_rec.user_id if acct_rec else None,
                "account_tenant_id": acct_rec.tenant_id if acct_rec else "tenant_default",
                "account_currency": acct_rec.currency if acct_rec else proposal.currency,
                "account_frozen": acct_rec.frozen if acct_rec else False,
                "account_state_version": acct_rec.state_version if acct_rec else 1,
                "payee_exists": payee_rec is not None,
                "payee_user_id": payee_rec.user_id if payee_rec else None,
                "payee_tenant_id": payee_rec.tenant_id if payee_rec else "tenant_default",
                "payee_corridor": payee_rec.corridor if payee_rec else None,
                "payee_verified": payee_rec.verified if payee_rec else True,
                "payee_sanctioned": payee_rec.sanctioned if payee_rec else False,
                "pinned_tool_hash": pinned_hash,
                "enforcement_mode": self.enforcement_mode.value,
            }
            if seeded_events:
                ledger_context["seeded_events"] = seeded_events
            if seeded_idempotency_keys:
                ledger_context["seeded_idempotency_keys"] = seeded_idempotency_keys

            # Apply state & ledger commits atomically inside transaction
            if commit:
                new_payee_cfg = self.policy.velocity_windows.new_payee
                is_new_payee = (
                    snapshot.payee_age_seconds is not None
                    and new_payee_cfg.min_payee_age_seconds is not None
                    and snapshot.payee_age_seconds < new_payee_cfg.min_payee_age_seconds
                )
                if final_action in (DecisionAction.ALLOW, DecisionAction.BOUNDED_REPAIR):
                    exec_amt = approved_amount if approved_amount is not None else proposal.amount
                    if proposal.tool_name in ("adjust_credit_limit", "reveal_personal_data"):
                        exec_amt_base = Decimal("0.00")
                    else:
                        _, exec_amt_base = self._safe_to_base(exec_amt, proposal.currency)
                    if proposal.idempotency_key:
                        self.state_store.mark_idempotency_key(
                            proposal.idempotency_key, proposal.proposal_id, proposal.timestamp
                        )
                    for nonce in nonces_to_burn:
                        self.state_store.mark_approval_nonce(nonce, proposal.proposal_id, proposal.timestamp)
                    if proposal.mandate is not None and proposal.mandate.nonce.strip():
                        self.state_store.mark_approval_nonce(
                            f"mandate:{proposal.mandate.nonce.strip()}",
                            proposal.proposal_id,
                            proposal.timestamp,
                        )
                    self.state_store.record_event(
                        VelocityEvent(
                            timestamp=proposal.timestamp,
                            session_id=proposal.session_id,
                            agent_id=proposal.agent_id,
                            user_id=proposal.user_id,
                            payee_id=proposal.payee_id,
                            is_new_payee=is_new_payee,
                            tool_name=proposal.tool_name,
                            amount=exec_amt,
                            tenant_id=proposal.tenant_id,
                            parent_trace_id=proposal.parent_trace_id,
                            is_hold=False,
                            normalized_amount_base=exec_amt_base,
                        )
                    )
                    if proposal.tool_name == "issue_refund" and proposal.order_id and order_rec is not None:
                        self.ledger.record_refund(proposal.order_id, exec_amt)
                    elif (
                        proposal.tool_name in ("create_payout", "initiate_wire")
                        and proposal.account_id
                        and acct_rec is not None
                    ):
                        acct_debit = self._safe_convert(exec_amt, proposal.currency, acct_rec.currency)
                        self.ledger.record_payout(proposal.account_id, acct_debit)
                    elif (
                        proposal.tool_name == "adjust_credit_limit"
                        and proposal.account_id
                        and acct_rec is not None
                    ):
                        acct_limit = self._safe_convert(exec_amt, proposal.currency, acct_rec.currency)
                        self.ledger.update_credit_limit(
                            proposal.account_id, acct_limit, at=proposal.timestamp
                        )
                elif final_action == DecisionAction.HOLD_FOR_APPROVAL:
                    self.state_store.record_event(
                        VelocityEvent(
                            timestamp=proposal.timestamp,
                            session_id=proposal.session_id,
                            agent_id=proposal.agent_id,
                            user_id=proposal.user_id,
                            payee_id=proposal.payee_id,
                            is_new_payee=is_new_payee,
                            tool_name=proposal.tool_name,
                            amount=proposal.amount,
                            tenant_id=proposal.tenant_id,
                            parent_trace_id=proposal.parent_trace_id,
                            is_hold=True,
                            normalized_amount_base=orig_base,
                        )
                    )

        total_ms = (Decimal(time.perf_counter_ns() - start_ns) / Decimal(1000000)).quantize(Decimal("0.001"))

        owasp_tags = map_reason_codes_to_owasp(reason_codes)
        decision = GateDecision(
            proposal_id=proposal.proposal_id,
            timestamp=proposal.timestamp,
            action=final_action,
            enforcement_mode=self.enforcement_mode,
            would_action=would_action,
            approved_amount=approved_amount,
            original_amount=proposal.amount,
            currency=proposal.currency,
            base_currency=self.policy.base_currency,
            normalized_amount_base=effective_base,
            reason_codes=reason_codes,
            owasp_categories=owasp_tags,
            summary=summary,
            checks=checks,
            risk_score=risk.score.quantize(Decimal("0.0001")),
            risk_signals=risk.signals,
            total_latency_ms=total_ms,
            policy_name=self.policy.policy_name,
            policy_hash=self.policy_hash,
            repaired_arguments=repaired_arguments,
            approval_challenge_hash=approval_challenge_hash,
            approval_verified_by=approval_verified_by,
        )

        if self.audit_logger is not None:
            self.audit_logger.append(
                proposal,
                decision,
                snapshot=snapshot,
                ledger_context=ledger_context,
            )

        return decision
