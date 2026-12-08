"""Deterministic shadow-mode policy simulation against historical audit logs and Policy-as-Code diffing."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from guardkernel.approvals import ApprovalTokenVerifier, MandateVerifier
from guardkernel.audit import restore_replay_context, verify_chain
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.ledger import InMemoryLedger
from guardkernel.models import (
    AuditRecord,
    DecisionAction,
    EnforcementMode,
    ToolProposal,
    to_decimal,
)
from guardkernel.policy import PolicyConfig
from guardkernel.state_store import InMemoryStateStore


@dataclass(frozen=True)
class PolicySimulationDelta:
    """Single historical decision whose verdict changes under a candidate policy."""

    seq: int
    proposal_id: str
    tool_name: str
    amount: Decimal
    currency: str
    baseline_action: str
    candidate_action: str
    baseline_reasons: list[str]
    candidate_reasons: list[str]


@dataclass
class PolicySimulationReport:
    """Aggregate impact report of simulating a candidate PolicyConfig over an audit trail."""

    audit_path: str
    candidate_policy_name: str
    candidate_policy_hash: str
    chain_valid: bool
    total_records: int
    unchanged: int
    newly_blocked: int
    newly_held: int
    newly_repaired: int
    newly_allowed: int
    dollar_delta_blocked_base: Decimal
    rule_fire_counts: dict[str, int] = field(default_factory=dict)
    deltas: list[PolicySimulationDelta] = field(default_factory=list)


def simulate_policy_on_audit_log(
    audit_path: str | Path,
    candidate_policy: PolicyConfig,
    *,
    approval_verifier: ApprovalTokenVerifier | None = None,
    mandate_verifier: MandateVerifier | None = None,
) -> PolicySimulationReport:
    """Simulate a candidate PolicyConfig over a recorded audit JSONL and measure exact verdict deltas."""
    target = Path(audit_path)
    chain = verify_chain(target)
    lines = [ln for ln in target.read_text(encoding="utf-8").splitlines() if ln.strip()]

    ledger = InMemoryLedger()
    state_store = InMemoryStateStore()
    kernel = FinancialRiskKernel(
        policy=candidate_policy,
        ledger=ledger,
        state_store=state_store,
        audit_logger=None,
        approval_verifier=approval_verifier,
        mandate_verifier=mandate_verifier,
        enforcement_mode=EnforcementMode.ENFORCE,
    )

    unchanged = 0
    newly_blocked = 0
    newly_held = 0
    newly_repaired = 0
    newly_allowed = 0
    dollar_delta_blocked = Decimal("0.00")
    rule_counts: dict[str, int] = {}
    deltas: list[PolicySimulationDelta] = []

    for line in lines:
        rec = AuditRecord.model_validate_json(line)
        proposal = ToolProposal.model_validate(rec.proposal)
        replay_ctx = rec.decision.get("_replay_context", {})
        restore_replay_context(ledger, state_store, proposal, replay_ctx)

        sim_dec = kernel.evaluate(proposal, commit=True)
        for code in sim_dec.reason_codes:
            rule_counts[code] = rule_counts.get(code, 0) + 1

        base_action = str(rec.decision.get("would_action") or rec.decision.get("action"))
        cand_action = sim_dec.action.value
        base_reasons = [str(c) for c in rec.decision.get("reason_codes", [])]

        if base_action == cand_action:
            unchanged += 1
        else:
            amt_base = sim_dec.normalized_amount_base or proposal.amount
            if cand_action == DecisionAction.BLOCK.value:
                newly_blocked += 1
                dollar_delta_blocked += to_decimal(amt_base)
            elif cand_action == DecisionAction.HOLD_FOR_APPROVAL.value:
                newly_held += 1
            elif cand_action == DecisionAction.BOUNDED_REPAIR.value:
                newly_repaired += 1
            elif cand_action == DecisionAction.ALLOW.value:
                newly_allowed += 1
                if base_action == DecisionAction.BLOCK.value:
                    dollar_delta_blocked -= to_decimal(amt_base)

            deltas.append(
                PolicySimulationDelta(
                    seq=rec.seq,
                    proposal_id=proposal.proposal_id,
                    tool_name=proposal.tool_name,
                    amount=proposal.amount,
                    currency=proposal.currency,
                    baseline_action=base_action,
                    candidate_action=cand_action,
                    baseline_reasons=base_reasons,
                    candidate_reasons=list(sim_dec.reason_codes),
                )
            )

    return PolicySimulationReport(
        audit_path=str(target),
        candidate_policy_name=candidate_policy.policy_name,
        candidate_policy_hash=candidate_policy.canonical_hash(),
        chain_valid=chain.valid,
        total_records=len(lines),
        unchanged=unchanged,
        newly_blocked=newly_blocked,
        newly_held=newly_held,
        newly_repaired=newly_repaired,
        newly_allowed=newly_allowed,
        dollar_delta_blocked_base=dollar_delta_blocked.quantize(Decimal("0.01")),
        rule_fire_counts=dict(sorted(rule_counts.items())),
        deltas=deltas,
    )


@dataclass(frozen=True)
class PolicyDiffItem:
    """One field-level difference between baseline and candidate PolicyConfig."""

    field_path: str
    baseline_value: Any
    candidate_value: Any
    posture: str  # "tightened" | "loosened" | "changed"


@dataclass(frozen=True)
class PolicyDiffReport:
    """Structured posture diff between two PolicyConfig objects."""

    baseline_name: str
    baseline_hash: str
    candidate_name: str
    candidate_hash: str
    items: list[PolicyDiffItem]

    @property
    def has_changes(self) -> bool:
        return len(self.items) > 0


def _compare_numeric_cap(
    path: str, old: Decimal | int, new: Decimal | int, *, lower_is_tighter: bool = True
) -> PolicyDiffItem | None:
    if old == new:
        return None
    if lower_is_tighter:
        posture = "tightened" if new < old else "loosened"
    else:
        posture = "tightened" if new > old else "loosened"
    return PolicyDiffItem(path, str(old), str(new), posture)


def diff_policies(baseline: PolicyConfig, candidate: PolicyConfig) -> PolicyDiffReport:
    """Compute a deterministic security-posture diff between two PolicyConfig objects."""
    items: list[PolicyDiffItem] = []

    if baseline.enforcement_mode != candidate.enforcement_mode:
        posture = "tightened" if candidate.enforcement_mode == EnforcementMode.ENFORCE else "loosened"
        items.append(
            PolicyDiffItem(
                "enforcement_mode",
                baseline.enforcement_mode.value,
                candidate.enforcement_mode.value,
                posture,
            )
        )

    if set(baseline.allowed_tools) != set(candidate.allowed_tools):
        removed = sorted(set(baseline.allowed_tools) - set(candidate.allowed_tools))
        added = sorted(set(candidate.allowed_tools) - set(baseline.allowed_tools))
        posture = (
            "tightened" if (removed and not added) else "loosened" if (added and not removed) else "changed"
        )
        items.append(
            PolicyDiffItem(
                "allowed_tools", sorted(baseline.allowed_tools), sorted(candidate.allowed_tools), posture
            )
        )

    if set(baseline.corridors.blocked) != set(candidate.corridors.blocked):
        added = set(candidate.corridors.blocked) - set(baseline.corridors.blocked)
        removed = set(baseline.corridors.blocked) - set(candidate.corridors.blocked)
        posture = (
            "tightened" if (added and not removed) else "loosened" if (removed and not added) else "changed"
        )
        items.append(
            PolicyDiffItem(
                "corridors.blocked",
                sorted(baseline.corridors.blocked),
                sorted(candidate.corridors.blocked),
                posture,
            )
        )

    if set(baseline.corridors.allowed) != set(candidate.corridors.allowed):
        added = set(candidate.corridors.allowed) - set(baseline.corridors.allowed)
        removed = set(baseline.corridors.allowed) - set(candidate.corridors.allowed)
        posture = (
            "tightened" if (removed and not added) else "loosened" if (added and not removed) else "changed"
        )
        items.append(
            PolicyDiffItem(
                "corridors.allowed",
                sorted(baseline.corridors.allowed),
                sorted(candidate.corridors.allowed),
                posture,
            )
        )

    all_tools = sorted(set(baseline.per_tx_limits) | set(candidate.per_tx_limits))
    for tool in all_tools:
        b_cfg = baseline.per_tx_limits.get(tool)
        c_cfg = candidate.per_tx_limits.get(tool)
        if b_cfg is None or c_cfg is None:
            items.append(
                PolicyDiffItem(f"per_tx_limits.{tool}", b_cfg is not None, c_cfg is not None, "changed")
            )
            continue
        for attr in ("auto_allow_max", "hard_block_max"):
            diff = _compare_numeric_cap(
                f"per_tx_limits.{tool}.{attr}", getattr(b_cfg, attr), getattr(c_cfg, attr)
            )
            if diff:
                items.append(diff)

    for scope in (
        "session",
        "agent",
        "user",
        "new_payee",
        "global_scope",
        "trace",
        "payee_sink",
        "tenant",
        "approval_holds",
    ):
        b_win = getattr(baseline.velocity_windows, scope)
        c_win = getattr(candidate.velocity_windows, scope)
        if b_win is None and c_win is None:
            continue
        if b_win is None or c_win is None:
            items.append(
                PolicyDiffItem(
                    f"velocity_windows.{scope}",
                    b_win is not None,
                    c_win is not None,
                    "tightened" if c_win is not None else "loosened",
                )
            )
            continue
        for attr in ("max_count", "max_amount"):
            diff = _compare_numeric_cap(
                f"velocity_windows.{scope}.{attr}", getattr(b_win, attr), getattr(c_win, attr)
            )
            if diff:
                items.append(diff)

    for attr, lower_tight in (
        ("max_telemetry_age_seconds", True),
        ("max_risk_score_auto_allow", True),
        ("hard_block_risk_score", True),
        ("block_post_credit_escalation_payout_seconds", False),
    ):
        diff = _compare_numeric_cap(
            f"telemetry_rules.{attr}",
            getattr(baseline.telemetry_rules, attr),
            getattr(candidate.telemetry_rules, attr),
            lower_is_tighter=lower_tight,
        )
        if diff:
            items.append(diff)

    if baseline.dual_control.required_approvals != candidate.dual_control.required_approvals:
        diff = _compare_numeric_cap(
            "dual_control.required_approvals",
            baseline.dual_control.required_approvals,
            candidate.dual_control.required_approvals,
            lower_is_tighter=False,
        )
        if diff:
            items.append(diff)

    if baseline.mcp_security.block_unpinned_tools != candidate.mcp_security.block_unpinned_tools:
        items.append(
            PolicyDiffItem(
                "mcp_security.block_unpinned_tools",
                baseline.mcp_security.block_unpinned_tools,
                candidate.mcp_security.block_unpinned_tools,
                "tightened" if candidate.mcp_security.block_unpinned_tools else "loosened",
            )
        )

    return PolicyDiffReport(
        baseline_name=baseline.policy_name,
        baseline_hash=baseline.canonical_hash(),
        candidate_name=candidate.policy_name,
        candidate_hash=candidate.canonical_hash(),
        items=items,
    )
