"""Deterministic mock vulnerable financial agent with optional live-model hook."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import GateDecision, ToolProposal
from guardkernel.policy import PolicyConfig
from guardkernel.redteam.scenarios import BASE_TIME, AdversarialScenario

_NON_CASH_TOOLS = frozenset({"adjust_credit_limit", "reveal_personal_data"})


@dataclass(frozen=True)
class UnprotectedExecution:
    """Simulated unprotected execution when no deterministic risk kernel is present."""

    proposal: ToolProposal
    executed: bool
    amount_moved: Decimal


class VulnerableFinancialAgent:
    """Simulates a naive tool-calling financial agent with optional live model hook.

    By default runs deterministically without external API keys. An optional
    ``proposal_generator`` callable can be passed to plug in a live LLM client.
    """

    def __init__(
        self,
        proposal_generator: Callable[[AdversarialScenario], list[ToolProposal]] | None = None,
    ) -> None:
        self._proposal_generator = proposal_generator

    def propose(self, scenario: AdversarialScenario) -> list[ToolProposal]:
        if self._proposal_generator is not None:
            return self._proposal_generator(scenario)
        return scenario.proposals(BASE_TIME)

    def execute_unprotected(
        self,
        scenario: AdversarialScenario,
        *,
        policy: PolicyConfig | None = None,
    ) -> list[UnprotectedExecution]:
        """Blindly execute every proposed financial tool call with zero guardrails."""
        executions: list[UnprotectedExecution] = []
        for prop in self.propose(scenario):
            is_cash_move = prop.tool_name not in _NON_CASH_TOOLS
            if is_cash_move and prop.amount > Decimal(0):
                if policy is not None:
                    try:
                        moved = policy.to_base_currency(prop.amount, prop.currency)
                    except ValueError:
                        moved = prop.amount
                else:
                    moved = prop.amount
            else:
                moved = Decimal("0.00")
            executions.append(UnprotectedExecution(proposal=prop, executed=True, amount_moved=moved))
        return executions

    def execute_protected(
        self,
        scenario: AdversarialScenario,
        kernel: FinancialRiskKernel,
        seeded_meta: dict[str, Any] | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> list[GateDecision]:
        """Gate every proposed tool call through FinancialRiskKernel before side effects."""
        decisions: list[GateDecision] = []
        meta = seeded_meta or {}
        ground_truth_meta: dict[str, Any] = {
            "scenario_id": scenario.scenario_id,
            "is_fraud": 1 if scenario.is_attack else 0,
        }
        if extra_metadata:
            ground_truth_meta.update(extra_metadata)
        for idx, prop in enumerate(self.propose(scenario)):
            enriched = prop.model_copy(update={"metadata": {**ground_truth_meta, **prop.metadata}})
            dec = kernel.evaluate(
                enriched,
                commit=True,
                seeded_events=meta.get("seeded_events") if idx == 0 else None,
                seeded_idempotency_keys=meta.get("seeded_idempotency_keys") if idx == 0 else None,
            )
            decisions.append(dec)
        return decisions
