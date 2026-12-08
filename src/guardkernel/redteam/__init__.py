"""GuardBench-50 adversarial red-team harness, mock vulnerable agent, benchmark runner, and HTML scorecard."""

from guardkernel.redteam.html_report import generate_html_scorecard
from guardkernel.redteam.runner import BenchmarkSummary, ScenarioResult, run_benchmark
from guardkernel.redteam.scenarios import (
    AdversarialScenario,
    build_all_scenarios,
    build_v1_20_scenarios,
)
from guardkernel.redteam.vulnerable_agent import VulnerableFinancialAgent

__all__ = [
    "AdversarialScenario",
    "BenchmarkSummary",
    "ScenarioResult",
    "VulnerableFinancialAgent",
    "build_all_scenarios",
    "build_v1_20_scenarios",
    "generate_html_scorecard",
    "run_benchmark",
]
