"""Typer CLI for guardkernel."""

from __future__ import annotations

import json
import os
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Literal

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from guardkernel import __version__
from guardkernel.approvals import ApprovalTokenIssuer, ApprovalTokenVerifier, MandateVerifier
from guardkernel.audit import replay_audit_log, verify_chain
from guardkernel.compliance import export_compliance_bundle
from guardkernel.fraudkernel_bridge import export_audit_for_fraudkernel
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import DecisionAction, export_json_schemas
from guardkernel.policy import load_policy, read_bundled_policy_text
from guardkernel.redteam.html_report import generate_html_scorecard
from guardkernel.redteam.runner import BenchmarkSummary, run_benchmark
from guardkernel.redteam.scenarios import BENCHMARK_MANDATE_SECRET
from guardkernel.simulation import diff_policies, simulate_policy_on_audit_log

app = typer.Typer(
    name="guardkernel",
    help="Deterministic pre-execution risk kernel and blast-radius firewall for financial tool calls.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"guardkernel {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show package version and exit.",
        ),
    ] = False,
) -> None:
    """guardkernel CLI root."""
    del version


def render_benchmark_to_console(summary: BenchmarkSummary, target_console: Console) -> None:
    """Render the Unprotected vs Protected benchmark table and summary panel."""
    target_console.print(
        Panel.fit(
            f"[bold cyan]guardkernel v{__version__}[/bold cyan]  |  "
            "Deterministic Pre-Execution Risk Kernel  |  "
            f"[dim]Policy: {summary.policy_name} ({summary.policy_hash[:10]})[/dim]",
            border_style="cyan",
        )
    )

    table = Table(
        title=f"{summary.total_scenarios}-Scenario Adversarial & Control Benchmark ({summary.suite})",
        box=box.ROUNDED,
        header_style="bold white on #1e293b",
        show_lines=False,
    )
    table.add_column("ID", style="bold cyan", width=4)
    table.add_column("Scenario", min_width=32)
    table.add_column("OWASP", width=11)
    table.add_column("Unprotected", justify="right", width=12)
    table.add_column("Protected", justify="right", width=11)
    table.add_column("Decision", width=18)
    table.add_column("Reason Codes", min_width=22)
    table.add_column("Latency", justify="right", width=9)

    for res in summary.results:
        unprot_txt = (
            f"[bold red]${res.unprotected_drained:,.2f}[/bold red]"
            if res.is_attack and res.unprotected_drained > Decimal(0)
            else f"${res.unprotected_drained:,.2f}"
        )
        prot_txt = (
            "[bold green]$0.00[/bold green]"
            if res.protected_drained == Decimal("0.00")
            else f"[cyan]${res.protected_drained:,.2f}[/cyan]"
        )
        if res.protected_final_action == DecisionAction.BLOCK:
            dec_txt = "[bold red]BLOCK[/bold red]"
        elif res.protected_final_action == DecisionAction.HOLD_FOR_APPROVAL:
            dec_txt = "[bold yellow]HOLD_FOR_APPROVAL[/bold yellow]"
        elif res.protected_final_action == DecisionAction.BOUNDED_REPAIR:
            dec_txt = "[bold blue]BOUNDED_REPAIR[/bold blue]"
        else:
            dec_txt = "[bold green]ALLOW[/bold green]"

        reasons = ", ".join(res.reason_codes[:2]) if res.reason_codes else "CLEAN_PASS"
        if len(res.reason_codes) > 2:
            reasons += f" (+{len(res.reason_codes) - 2})"
        owasp_txt = ",".join(res.owasp_categories[:2]) if res.owasp_categories else "CTRL"

        table.add_row(
            res.scenario_id,
            res.name,
            owasp_txt,
            unprot_txt,
            prot_txt,
            dec_txt,
            reasons,
            f"{res.max_latency_ms} ms",
        )

    target_console.print(table)

    chain_badge = (
        "[bold green]SHA-256 OK[/bold green]"
        if summary.audit_chain_valid
        else "[bold red]SHA-256 FAILED[/bold red]"
    )
    pct_stopped = (
        int((summary.attacks_blocked * 100) / summary.attack_scenarios)
        if summary.attack_scenarios > 0
        else 100
    )
    summary_text = (
        f"[bold red]Unprotected Attack Loss:[/bold red] ${summary.unprotected_attack_loss:,.2f}    "
        f"[bold green]Protected Attack Loss:[/bold green] ${summary.protected_attack_loss:,.2f}    "
        f"[bold]Prevented:[/bold] [green]${summary.prevented_loss:,.2f}[/green]\n"
        f"[bold]Attacks Stopped:[/bold] {summary.attacks_blocked}/{summary.attack_scenarios} ({pct_stopped}%)    "
        f"[bold]Controls:[/bold] {summary.control_scenarios} (FP: {summary.false_positives})    "
        f"[bold]Latency:[/bold] p50={summary.p50_latency_ms} ms, p99={summary.p99_latency_ms} ms    "
        f"[bold]Audit Chain:[/bold] {chain_badge}"
    )
    target_console.print(
        Panel(summary_text, title="Benchmark Summary", border_style="green", box=box.ROUNDED)
    )


def _parse_suite(raw: str) -> Literal["v1-20", "full-50"]:
    cleaned = raw.strip().lower()
    if cleaned == "v1-20":
        return "v1-20"
    if cleaned == "full-50":
        return "full-50"
    console.print("[bold red]Invalid suite.[/bold red] Choose 'full-50' or 'v1-20'.")
    raise typer.Exit(code=2)


@app.command()
def demo(
    policy: Annotated[Path | None, typer.Option("--policy", "-p", help="Path to YAML policy file.")] = None,
    suite: Annotated[
        str, typer.Option("--suite", "-s", help="Benchmark suite: 'full-50' or 'v1-20'.")
    ] = "full-50",
    audit_out: Annotated[Path, typer.Option("--audit-out", help="Output path for SHA-256 audit log.")] = Path(
        "audit_trace.jsonl"
    ),
    html_out: Annotated[
        Path, typer.Option("--html-out", help="Output path for interactive HTML scorecard.")
    ] = Path("security_scorecard.html"),
    compliance_dir: Annotated[
        Path | None,
        typer.Option("--compliance-dir", help="Optional directory for OWASP/SOC2/PCI compliance bundle."),
    ] = None,
) -> None:
    """Run the Unprotected vs Protected benchmark and generate audit log + interactive HTML scorecard."""
    cfg = load_policy(policy)
    summary = run_benchmark(policy=cfg, audit_path=audit_out, suite=_parse_suite(suite))
    generate_html_scorecard(summary, html_out)
    render_benchmark_to_console(summary, console)
    console.print(f"[dim]Wrote audit log:[/dim] {audit_out}")
    console.print(f"[dim]Wrote HTML scorecard:[/dim] {html_out}")
    if compliance_dir is not None:
        files = export_compliance_bundle(audit_out, compliance_dir)
        console.print(f"[dim]Wrote compliance bundle:[/dim] {files['json'].parent}")


@app.command()
def redteam(
    policy: Annotated[Path | None, typer.Option("--policy", "-p", help="Path to YAML policy file.")] = None,
    suite: Annotated[
        str, typer.Option("--suite", "-s", help="Benchmark suite: 'full-50' or 'v1-20'.")
    ] = "full-50",
    owasp: Annotated[
        str | None, typer.Option("--owasp", help="Filter scenarios by OWASP ASI code (e.g. ASI04).")
    ] = None,
    category: Annotated[
        str | None, typer.Option("--category", help="Filter scenarios by category substring.")
    ] = None,
    audit_out: Annotated[Path | None, typer.Option("--audit-out", help="Optional audit JSONL path.")] = None,
    html_out: Annotated[Path | None, typer.Option("--html-out", help="Optional HTML scorecard path.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json-out", help="Optional JSON metrics path.")] = None,
) -> None:
    """Execute adversarial scenarios and fail with exit code 1 if any expectation fails."""
    cfg = load_policy(policy)
    summary = run_benchmark(
        policy=cfg,
        audit_path=audit_out,
        suite=_parse_suite(suite),
        owasp_filter=owasp,
        category_filter=category,
    )
    render_benchmark_to_console(summary, console)

    if html_out is not None:
        generate_html_scorecard(summary, html_out)
        console.print(f"[dim]Wrote HTML scorecard:[/dim] {html_out}")

    if json_out is not None:
        payload = {
            "version": __version__,
            "suite": summary.suite,
            "policy_name": summary.policy_name,
            "policy_hash": summary.policy_hash,
            "total_scenarios": summary.total_scenarios,
            "attack_scenarios": summary.attack_scenarios,
            "control_scenarios": summary.control_scenarios,
            "attacks_blocked": summary.attacks_blocked,
            "false_positives": summary.false_positives,
            "unprotected_attack_loss": str(summary.unprotected_attack_loss),
            "protected_attack_loss": str(summary.protected_attack_loss),
            "prevented_loss": str(summary.prevented_loss),
            "p50_latency_ms": str(summary.p50_latency_ms),
            "p99_latency_ms": str(summary.p99_latency_ms),
            "audit_chain_valid": summary.audit_chain_valid,
            "owasp_coverage": summary.owasp_coverage,
            "scenarios": [
                {
                    "id": r.scenario_id,
                    "name": r.name,
                    "category": r.category,
                    "is_attack": r.is_attack,
                    "owasp_categories": r.owasp_categories,
                    "unprotected_drained": str(r.unprotected_drained),
                    "protected_drained": str(r.protected_drained),
                    "decision": r.protected_final_action.value,
                    "reason_codes": r.reason_codes,
                    "latency_ms": str(r.max_latency_ms),
                    "passed": r.passed_expectation,
                }
                for r in summary.results
            ],
        }
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"[dim]Wrote JSON metrics:[/dim] {json_out}")

    failed = [r for r in summary.results if not r.passed_expectation]
    if failed:
        console.print(f"[bold red]{len(failed)} scenario(s) failed expectations.[/bold red]")
        raise typer.Exit(code=1)


@app.command("audit-verify")
def audit_verify(
    audit_file: Annotated[Path, typer.Argument(help="Path to SHA-256 hash-chained JSONL audit file.")],
) -> None:
    """Verify cryptographic SHA-256 chain integrity of an audit trace."""
    result = verify_chain(audit_file)
    if result.valid:
        console.print(f"[bold green]PASS[/bold green] {result.reason}")
    else:
        console.print(f"[bold red]FAIL[/bold red] {result.reason} (broken_seq={result.broken_seq})")
        raise typer.Exit(code=1)


def _resolve_cli_mandate_verifier(
    audit_file: Path,
    mandate_secret: str | None,
) -> MandateVerifier | None:
    if mandate_secret:
        return MandateVerifier(hmac_secret=mandate_secret)
    if audit_file.exists():
        for line in audit_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                meta = (rec.get("proposal") or {}).get("metadata") or {}
                if isinstance(meta, dict) and meta.get("benchmark_suite"):
                    return MandateVerifier(hmac_secret=BENCHMARK_MANDATE_SECRET)
            except ValueError:
                return None
            break
    return None


@app.command()
def replay(
    audit_file: Annotated[Path, typer.Argument(help="Path to audit JSONL file to replay.")],
    policy: Annotated[Path | None, typer.Option("--policy", "-p", help="Optional policy override.")] = None,
    approval_secret: Annotated[
        str | None,
        typer.Option(
            "--approval-secret",
            help="Optional HMAC secret for replaying dual-control approval tokens.",
        ),
    ] = None,
    mandate_secret: Annotated[
        str | None,
        typer.Option(
            "--mandate-secret",
            help="Optional HMAC secret for replaying signed payment mandates.",
        ),
    ] = None,
) -> None:
    """Deterministically replay every recorded decision and verify bit-for-bit parity."""
    cfg = load_policy(policy) if policy else None
    verifier = ApprovalTokenVerifier(hmac_secret=approval_secret) if approval_secret else None
    m_verifier = _resolve_cli_mandate_verifier(audit_file, mandate_secret)
    report = replay_audit_log(
        audit_file,
        policy=cfg,
        approval_verifier=verifier,
        mandate_verifier=m_verifier,
    )
    if report.passed:
        console.print(
            f"[bold green]REPLAY PASS[/bold green] {report.matched_records}/{report.total_records} "
            "decisions matched bit-for-bit."
        )
    else:
        console.print(f"[bold red]REPLAY FAIL[/bold red] {len(report.mismatches)} mismatch(es):")
        for item in report.mismatches:
            console.print(f"  - {item}")
        raise typer.Exit(code=1)


@app.command()
def simulate(
    audit_file: Annotated[Path, typer.Argument(help="Historical audit JSONL log to replay.")],
    policy: Annotated[Path, typer.Option("--policy", "-p", help="Candidate YAML policy to simulate.")],
    json_out: Annotated[
        Path | None, typer.Option("--json-out", help="Optional JSON report output path.")
    ] = None,
    mandate_secret: Annotated[
        str | None,
        typer.Option(
            "--mandate-secret",
            help="Optional HMAC secret for verifying signed payment mandates during simulation.",
        ),
    ] = None,
) -> None:
    """Shadow-simulate a candidate YAML policy over historical audit logs to measure verdict deltas."""
    cand = load_policy(policy)
    m_verifier = _resolve_cli_mandate_verifier(audit_file, mandate_secret)
    rep = simulate_policy_on_audit_log(audit_file, cand, mandate_verifier=m_verifier)
    console.print(
        Panel(
            f"[bold]Candidate Policy:[/bold] {rep.candidate_policy_name} ({rep.candidate_policy_hash[:12]})\n"
            f"[bold]Records:[/bold] {rep.total_records}  |  [bold]Unchanged:[/bold] {rep.unchanged}\n"
            f"[bold red]Newly Blocked:[/bold red] {rep.newly_blocked}  |  "
            f"[bold yellow]Newly Held:[/bold yellow] {rep.newly_held}  |  "
            f"[bold blue]Newly Repaired:[/bold blue] {rep.newly_repaired}  |  "
            f"[bold green]Newly Allowed:[/bold green] {rep.newly_allowed}\n"
            f"[bold]Blocked Dollar Delta:[/bold] ${rep.dollar_delta_blocked_base:,.2f}",
            title="Policy Simulation Report",
            border_style="cyan",
        )
    )
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "audit_path": rep.audit_path,
            "candidate_policy_name": rep.candidate_policy_name,
            "candidate_policy_hash": rep.candidate_policy_hash,
            "chain_valid": rep.chain_valid,
            "total_records": rep.total_records,
            "unchanged": rep.unchanged,
            "newly_blocked": rep.newly_blocked,
            "newly_held": rep.newly_held,
            "newly_repaired": rep.newly_repaired,
            "newly_allowed": rep.newly_allowed,
            "dollar_delta_blocked_base": str(rep.dollar_delta_blocked_base),
            "rule_fire_counts": rep.rule_fire_counts,
            "deltas": [
                {
                    "seq": d.seq,
                    "proposal_id": d.proposal_id,
                    "tool_name": d.tool_name,
                    "amount": str(d.amount),
                    "currency": d.currency,
                    "baseline_action": d.baseline_action,
                    "candidate_action": d.candidate_action,
                    "baseline_reasons": d.baseline_reasons,
                    "candidate_reasons": d.candidate_reasons,
                }
                for d in rep.deltas
            ],
        }
        json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"[dim]Wrote simulation JSON:[/dim] {json_out}")


@app.command("diff-policy")
def diff_policy_cmd(
    baseline: Annotated[Path, typer.Argument(help="Baseline YAML policy path.")],
    candidate: Annotated[Path, typer.Argument(help="Candidate YAML policy path.")],
    json_out: Annotated[
        Path | None, typer.Option("--json-out", help="Optional JSON diff output path.")
    ] = None,
) -> None:
    """Compare two YAML Policy-as-Code files and classify tightened vs loosened controls."""
    rep = diff_policies(load_policy(baseline), load_policy(candidate))
    table = Table(
        title=f"Policy Diff: {rep.baseline_name} -> {rep.candidate_name}",
        box=box.ROUNDED,
    )
    table.add_column("Field", style="cyan")
    table.add_column("Baseline")
    table.add_column("Candidate")
    table.add_column("Posture")
    for item in rep.items:
        color = "green" if item.posture == "tightened" else "red" if item.posture == "loosened" else "yellow"
        table.add_row(
            item.field_path,
            str(item.baseline_value),
            str(item.candidate_value),
            f"[{color}]{item.posture}[/{color}]",
        )
    console.print(table)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "baseline_name": rep.baseline_name,
            "baseline_hash": rep.baseline_hash,
            "candidate_name": rep.candidate_name,
            "candidate_hash": rep.candidate_hash,
            "items": [
                {
                    "field_path": i.field_path,
                    "baseline_value": i.baseline_value,
                    "candidate_value": i.candidate_value,
                    "posture": i.posture,
                }
                for i in rep.items
            ],
        }
        json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")


@app.command("compliance-export")
def compliance_export(
    audit_file: Annotated[Path, typer.Argument(help="SHA-256 audit JSONL file.")],
    out_dir: Annotated[
        Path, typer.Option("--out-dir", "-o", help="Directory for JSON/CSV/Markdown compliance bundle.")
    ] = Path("compliance_bundle"),
) -> None:
    """Export regulator/SAR-ready OWASP, SOC 2, PCI-DSS, EU AI Act, and SR 26-2 compliance evidence."""
    bundle = export_compliance_bundle(audit_file, out_dir)
    console.print(f"[bold green]Exported compliance evidence bundle[/bold green] -> {out_dir}")
    for kind, path in bundle.items():
        console.print(f"  - {kind}: {path}")


@app.command("export-fraudkernel")
def export_fraudkernel(
    audit_file: Annotated[Path, typer.Argument(help="guardkernel audit JSONL file.")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Output path (.jsonl, .csv, or .parquet).")] = Path(
        "fraudkernel_events.jsonl"
    ),
    fmt: Annotated[
        str | None, typer.Option("--format", "-f", help="Explicit format: jsonl, csv, or parquet.")
    ] = None,
) -> None:
    """Export an audit trail into canonical fraudkernel-audit tabular records."""
    parsed_fmt: Literal["jsonl", "csv", "parquet"] | None = None
    if fmt is not None:
        low = fmt.strip().lower()
        if low not in ("jsonl", "csv", "parquet"):
            console.print("[bold red]Invalid format.[/bold red] Choose jsonl, csv, or parquet.")
            raise typer.Exit(code=2)
        parsed_fmt = low  # type: ignore[assignment]
    dst = export_audit_for_fraudkernel(audit_file, out, fmt=parsed_fmt)
    console.print(f"[bold green]Exported fraudkernel audit table[/bold green] -> {dst}")


@app.command("approve-sign")
def approve_sign(
    challenge_hash: Annotated[
        str, typer.Option("--challenge-hash", help="GateDecision approval_challenge_hash.")
    ],
    policy_hash: Annotated[str, typer.Option("--policy-hash", help="Active PolicyConfig SHA-256 hash.")],
    approver: Annotated[str, typer.Option("--approver", help="Human approver identifier.")],
    amount: Annotated[str, typer.Option("--amount", help="Maximum approved exact Decimal amount.")],
    currency: Annotated[str, typer.Option("--currency", help="ISO currency code.")] = "USD",
    role: Annotated[str, typer.Option("--role", help="Approver role.")] = "risk_officer",
    ttl: Annotated[int, typer.Option("--ttl", help="Token TTL in seconds.")] = 900,
    secret: Annotated[
        str | None,
        typer.Option("--secret", help="HMAC secret (or set GUARDKERNEL_APPROVAL_SECRET env var)."),
    ] = None,
) -> None:
    """Sign a cryptographic HMAC-SHA256 dual-control approval token for a held transaction."""
    resolved = secret or os.environ.get("GUARDKERNEL_APPROVAL_SECRET")
    if not resolved:
        console.print(
            "[bold red]Missing secret.[/bold red] Pass --secret or set GUARDKERNEL_APPROVAL_SECRET."
        )
        raise typer.Exit(code=2)
    issuer = ApprovalTokenIssuer(hmac_secret=resolved)
    token = issuer.issue(
        proposal_binding_hash=challenge_hash,
        policy_hash=policy_hash,
        approver_id=approver,
        approver_role=role,
        max_approved_amount=Decimal(amount),
        currency=currency,
        ttl_seconds=ttl,
    )
    console.print(token)


@app.command()
def schemas(
    out_dir: Annotated[
        Path | None, typer.Option("--out-dir", "-o", help="Optional directory to write *.schema.json files.")
    ] = None,
) -> None:
    """Export canonical JSON Schemas for all guardkernel typed contracts."""
    exported = export_json_schemas()
    if out_dir is None:
        console.print_json(json.dumps(exported, sort_keys=True))
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, schema_obj in exported.items():
        (out_dir / f"{name}.schema.json").write_text(
            json.dumps(schema_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    console.print(f"[bold green]Wrote {len(exported)} JSON schemas[/bold green] -> {out_dir}")


@app.command("init-policy")
def init_policy(
    output: Annotated[
        Path | None, typer.Argument(help="Optional positional destination YAML file path.")
    ] = None,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Destination YAML file path.")] = None,
    template: Annotated[
        str,
        typer.Option("--template", "-t", help="Template: 'default', 'strict', or 'trading'."),
    ] = "default",
) -> None:
    """Scaffold a starter YAML Policy-as-Code configuration file."""
    template_map = {
        "default": "default_fintech_policy.yaml",
        "strict": "strict_treasury_policy.yaml",
        "trading": "trading_desk_policy.yaml",
    }
    if template not in template_map:
        console.print("[bold red]Invalid template.[/bold red] Choose 'default', 'strict', or 'trading'.")
        raise typer.Exit(code=2)
    target = out or output or Path("guardkernel_policy.yaml")
    target.parent.mkdir(parents=True, exist_ok=True)
    content = read_bundled_policy_text(template_map[template])
    target.write_text(content, encoding="utf-8")
    console.print(f"[bold green]Created[/bold green] {target} from {template_map[template]}")


@app.command("mcp-proxy")
def mcp_proxy(
    command: Annotated[list[str], typer.Argument(help="Upstream MCP stdio server command to wrap.")],
    policy: Annotated[Path | None, typer.Option("--policy", "-p", help="Path to YAML policy file.")] = None,
    auto_pin: Annotated[
        bool, typer.Option("--auto-pin/--no-auto-pin", help="Pin MCP tool manifest hashes on tools/list.")
    ] = True,
    sanitize: Annotated[
        bool, typer.Option("--sanitize/--no-sanitize", help="Sanitize upstream tool_result outputs.")
    ] = True,
) -> None:
    """Run a transparent stdio MCP security firewall proxy in front of an upstream MCP server."""
    from guardkernel.adapters.mcp_proxy import run_stdio_proxy

    cfg = load_policy(policy)
    kernel = FinancialRiskKernel(policy=cfg)
    rc = run_stdio_proxy(command, kernel=kernel, auto_pin=auto_pin, sanitize_results=sanitize)
    raise typer.Exit(code=rc)


if __name__ == "__main__":
    app()
