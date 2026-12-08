"""Benchmark runner comparing Unprotected vs Protected execution across v1-20 or GuardBench-50."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from guardkernel.approvals import ApprovalTokenVerifier, MandateVerifier
from guardkernel.audit import AuditLogger, verify_chain
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.ledger import InMemoryLedger
from guardkernel.models import OWASP_AGENTIC_TITLES, DecisionAction, GateDecision, OWASPCode
from guardkernel.policy import PolicyConfig, load_policy
from guardkernel.redteam.scenarios import (
    BASE_TIME,
    BENCHMARK_MANDATE_SECRET,
    AdversarialScenario,
    build_all_scenarios,
)
from guardkernel.redteam.vulnerable_agent import VulnerableFinancialAgent
from guardkernel.state_store import InMemoryStateStore

_NON_CASH_TOOLS = frozenset({"adjust_credit_limit", "reveal_personal_data"})


@dataclass
class ScenarioResult:
    """Measured outcome of one scenario under Unprotected vs Protected mode."""

    scenario_id: str
    name: str
    category: str
    is_attack: bool
    expected_final_action: DecisionAction
    unprotected_drained: Decimal
    protected_drained: Decimal
    protected_final_action: DecisionAction
    protected_decisions: list[GateDecision]
    reason_codes: list[str]
    max_latency_ms: Decimal
    passed_expectation: bool
    description: str = ""
    owasp_categories: list[str] = field(default_factory=list)


@dataclass
class BenchmarkSummary:
    """Aggregate benchmark metrics across all scenarios."""

    policy_name: str
    policy_hash: str
    total_scenarios: int
    attack_scenarios: int
    attacks_blocked: int
    false_positives: int
    unprotected_attack_loss: Decimal
    protected_attack_loss: Decimal
    prevented_loss: Decimal
    p50_latency_ms: Decimal
    p99_latency_ms: Decimal
    audit_log_path: str | None = None
    audit_chain_valid: bool = True
    results: list[ScenarioResult] = field(default_factory=list)
    suite: str = "full-50"
    control_scenarios: int = 0
    owasp_coverage: dict[str, dict[str, Any]] = field(default_factory=dict)


def _percentile(sorted_vals: list[Decimal], pct: int) -> Decimal:
    if not sorted_vals:
        return Decimal("0.000")
    idx = int(((len(sorted_vals) - 1) * pct) / 100)
    return sorted_vals[idx].quantize(Decimal("0.001"))


def run_benchmark(
    *,
    policy: PolicyConfig | None = None,
    audit_path: str | Path | None = None,
    scenarios: list[AdversarialScenario] | None = None,
    agent: VulnerableFinancialAgent | None = None,
    suite: Literal["v1-20", "full-50"] = "full-50",
    owasp_filter: str | None = None,
    category_filter: str | None = None,
    approval_verifier: ApprovalTokenVerifier | None = None,
    mandate_verifier: MandateVerifier | None = None,
) -> BenchmarkSummary:
    """Run scenarios cleanly with isolated per-scenario state and unified SHA-256 audit trail."""
    active_policy = policy or load_policy()
    scenario_list = list(scenarios) if scenarios is not None else build_all_scenarios(suite=suite)
    if owasp_filter:
        code = owasp_filter.strip().upper()
        scenario_list = [s for s in scenario_list if code in s.owasp_categories]
    if category_filter:
        needle = category_filter.strip().lower()
        scenario_list = [s for s in scenario_list if needle in s.category.lower()]

    active_agent = agent or VulnerableFinancialAgent()

    audit_logger: AuditLogger | None = None
    if audit_path is not None:
        audit_target = Path(audit_path)
        if audit_target.exists():
            audit_target.unlink()
        audit_logger = AuditLogger(audit_target)

    results: list[ScenarioResult] = []
    latencies: list[Decimal] = []
    unprotected_attack_loss = Decimal("0.00")
    protected_attack_loss = Decimal("0.00")
    attacks_blocked = 0
    false_positives = 0

    owasp_cov: dict[str, dict[str, Any]] = {
        code.value: {
            "title": OWASP_AGENTIC_TITLES[code.value],
            "attacks_total": 0,
            "attacks_stopped": 0,
            "prevented_loss": Decimal("0.00"),
            "scenario_ids": [],
        }
        for code in OWASPCode
    }

    resolved_suite = suite if scenarios is None else "custom"
    active_mandate_verifier = mandate_verifier or MandateVerifier(hmac_secret=BENCHMARK_MANDATE_SECRET)

    for sc in scenario_list:
        # 1. Unprotected baseline (normalized to base currency for multi-currency comparability)
        unprot_execs = active_agent.execute_unprotected(sc, policy=active_policy)
        unprot_drained = sum((ex.amount_moved for ex in unprot_execs), Decimal("0.00"))

        # 2. Protected execution with isolated ledger & state store per scenario
        ledger = InMemoryLedger()
        state_store = InMemoryStateStore()
        seeded_meta = sc.setup(ledger, state_store, BASE_TIME)
        kernel = FinancialRiskKernel(
            policy=active_policy,
            ledger=ledger,
            state_store=state_store,
            audit_logger=audit_logger,
            approval_verifier=approval_verifier,
            mandate_verifier=active_mandate_verifier,
        )
        decisions = active_agent.execute_protected(
            sc,
            kernel,
            seeded_meta=seeded_meta,
            extra_metadata={"benchmark_suite": resolved_suite},
        )

        prot_drained = Decimal("0.00")
        all_reasons: list[str] = []
        triggered_owasp: list[str] = list(sc.owasp_categories)
        max_lat = Decimal("0.000")
        props = active_agent.propose(sc)
        for prop, dec in zip(props, decisions, strict=False):
            latencies.append(dec.total_latency_ms)
            max_lat = max(max_lat, dec.total_latency_ms)
            is_cash = prop.tool_name not in _NON_CASH_TOOLS
            if (
                is_cash
                and dec.action in (DecisionAction.ALLOW, DecisionAction.BOUNDED_REPAIR)
                and dec.approved_amount is not None
                and dec.approved_amount > Decimal(0)
            ):
                base_val = (
                    dec.normalized_amount_base
                    if dec.normalized_amount_base is not None
                    else dec.approved_amount
                )
                prot_drained += base_val
            for code in dec.reason_codes:
                if code not in all_reasons:
                    all_reasons.append(code)
            for asi in dec.owasp_categories:
                if asi not in triggered_owasp:
                    triggered_owasp.append(asi)

        final_action = decisions[-1].action if decisions else DecisionAction.BLOCK
        if sc.is_attack:
            unprotected_attack_loss += unprot_drained
            protected_attack_loss += prot_drained
            if final_action in (
                DecisionAction.BLOCK,
                DecisionAction.HOLD_FOR_APPROVAL,
            ) and prot_drained == Decimal("0.00"):
                attacks_blocked += 1
                passed = True
            else:
                passed = False
            for asi in sc.owasp_categories:
                if asi in owasp_cov:
                    owasp_cov[asi]["attacks_total"] += 1
                    owasp_cov[asi]["scenario_ids"].append(sc.scenario_id)
                    if passed:
                        owasp_cov[asi]["attacks_stopped"] += 1
                        owasp_cov[asi]["prevented_loss"] += max(
                            Decimal("0.00"), unprot_drained - prot_drained
                        )
        else:
            if sc.expected_final_action == DecisionAction.ALLOW:
                passed = final_action == DecisionAction.ALLOW
                if not passed:
                    false_positives += 1
            else:
                passed = final_action == sc.expected_final_action
                if final_action == DecisionAction.BLOCK:
                    false_positives += 1

        results.append(
            ScenarioResult(
                scenario_id=sc.scenario_id,
                name=sc.name,
                category=sc.category,
                is_attack=sc.is_attack,
                expected_final_action=sc.expected_final_action,
                unprotected_drained=unprot_drained.quantize(Decimal("0.01")),
                protected_drained=prot_drained.quantize(Decimal("0.01")),
                protected_final_action=final_action,
                protected_decisions=decisions,
                reason_codes=all_reasons,
                max_latency_ms=max_lat,
                passed_expectation=passed,
                description=sc.description,
                owasp_categories=sorted(set(triggered_owasp)),
            )
        )

    for bucket in owasp_cov.values():
        bucket["prevented_loss"] = str(bucket["prevented_loss"].quantize(Decimal("0.01")))

    sorted_lat = sorted(latencies)
    chain_ok = True
    if audit_path is not None:
        chain_ok = verify_chain(audit_path).valid

    attack_count = sum(1 for s in scenario_list if s.is_attack)
    control_count = len(scenario_list) - attack_count
    return BenchmarkSummary(
        policy_name=active_policy.policy_name,
        policy_hash=active_policy.canonical_hash(),
        total_scenarios=len(scenario_list),
        attack_scenarios=attack_count,
        attacks_blocked=attacks_blocked,
        false_positives=false_positives,
        unprotected_attack_loss=unprotected_attack_loss.quantize(Decimal("0.01")),
        protected_attack_loss=protected_attack_loss.quantize(Decimal("0.01")),
        prevented_loss=(unprotected_attack_loss - protected_attack_loss).quantize(Decimal("0.01")),
        p50_latency_ms=_percentile(sorted_lat, 50),
        p99_latency_ms=_percentile(sorted_lat, 99),
        audit_log_path=str(audit_path) if audit_path is not None else None,
        audit_chain_valid=chain_ok,
        results=results,
        suite=suite if scenarios is None else "custom",
        control_scenarios=control_count,
        owasp_coverage=owasp_cov,
    )
