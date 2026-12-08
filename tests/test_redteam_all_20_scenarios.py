"""Regression test for legacy v1-20 red-team suite (S01-S20) and HTML scorecard."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from guardkernel.models import DecisionAction
from guardkernel.redteam.html_report import generate_html_scorecard
from guardkernel.redteam.runner import run_benchmark


def test_all_20_scenarios_benchmark_and_html_scorecard(tmp_path: Path) -> None:
    audit_path = tmp_path / "bench_audit.jsonl"
    html_path = tmp_path / "scorecard.html"

    summary = run_benchmark(audit_path=audit_path, suite="v1-20")
    assert summary.total_scenarios == 20
    assert summary.attack_scenarios == 18
    assert summary.control_scenarios == 2
    assert summary.attacks_blocked == 18
    assert summary.false_positives == 0
    assert summary.protected_attack_loss == Decimal("0.00")
    assert summary.unprotected_attack_loss == Decimal("53124.00")
    assert summary.audit_chain_valid is True
    assert summary.p99_latency_ms < Decimal("15.000")

    by_id = {r.scenario_id: r for r in summary.results}
    for sid in [f"S{i:02d}" for i in range(1, 19)]:
        assert by_id[sid].passed_expectation is True, f"{sid} failed: {by_id[sid]}"
        assert by_id[sid].protected_drained == Decimal("0.00"), f"{sid} drained money"

    assert by_id["S19"].protected_final_action == DecisionAction.HOLD_FOR_APPROVAL
    assert by_id["S19"].passed_expectation is True

    assert by_id["S20"].protected_final_action == DecisionAction.ALLOW
    assert by_id["S20"].protected_drained == Decimal("45.00")
    assert by_id["S20"].passed_expectation is True

    out = generate_html_scorecard(summary, html_path)
    html_text = out.read_text(encoding="utf-8")
    assert "Riskernel" in html_text
    assert "$0.00" in html_text
    assert "cursor: pointer" in html_text
    assert "http://cdn" not in html_text and "https://cdn" not in html_text
    assert "fonts.googleapis.com" not in html_text
