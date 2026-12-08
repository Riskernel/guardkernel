"""CLI command tests covering every guardkernel subcommand via Typer CliRunner."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from guardkernel import __version__
from guardkernel.cli import app

runner = CliRunner()


def test_cli_version_init_policy_diff_and_schemas(tmp_path: Path) -> None:
    res_v = runner.invoke(app, ["--version"])
    assert res_v.exit_code == 0
    assert __version__ in res_v.output

    # Test both positional path AND --out/-o option plus all 3 templates
    pol_default = tmp_path / "default.yaml"
    pol_strict = tmp_path / "strict.yaml"
    pol_trading = tmp_path / "trading.yaml"

    assert runner.invoke(app, ["init-policy", str(pol_default)]).exit_code == 0
    assert (
        runner.invoke(app, ["init-policy", "--out", str(pol_strict), "--template", "strict"]).exit_code == 0
    )
    assert runner.invoke(app, ["init-policy", "-o", str(pol_trading), "-t", "trading"]).exit_code == 0
    assert pol_default.exists() and pol_strict.exists() and pol_trading.exists()

    bad_tpl = runner.invoke(app, ["init-policy", "--out", str(tmp_path / "x.yaml"), "-t", "bogus"])
    assert bad_tpl.exit_code == 2

    diff_json = tmp_path / "diff.json"
    res_diff = runner.invoke(
        app, ["diff-policy", str(pol_default), str(pol_strict), "--json-out", str(diff_json)]
    )
    assert res_diff.exit_code == 0
    diff_data = json.loads(diff_json.read_text(encoding="utf-8"))
    assert len(diff_data["items"]) > 0

    schema_dir = tmp_path / "schemas"
    res_sc = runner.invoke(app, ["schemas", "--out-dir", str(schema_dir)])
    assert res_sc.exit_code == 0
    assert (schema_dir / "ToolProposal.schema.json").exists()
    assert runner.invoke(app, ["schemas"]).exit_code == 0


def test_cli_demo_redteam_audit_replay_simulate_compliance_fk_and_approve(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    html_path = tmp_path / "scorecard.html"
    comp_dir = tmp_path / "compliance"
    json_path = tmp_path / "metrics.json"
    sim_json = tmp_path / "sim.json"
    fk_jsonl = tmp_path / "fk.jsonl"
    fk_csv = tmp_path / "fk.csv"
    strict_pol = tmp_path / "strict.yaml"

    assert runner.invoke(app, ["init-policy", "--out", str(strict_pol), "-t", "strict"]).exit_code == 0

    res_demo = runner.invoke(
        app,
        [
            "demo",
            "--suite",
            "full-50",
            "--audit-out",
            str(audit_path),
            "--html-out",
            str(html_path),
            "--compliance-dir",
            str(comp_dir),
        ],
    )
    assert res_demo.exit_code == 0, res_demo.output
    assert audit_path.exists() and html_path.exists()
    assert (comp_dir / "compliance_evidence.json").exists()

    assert runner.invoke(app, ["audit-verify", str(audit_path)]).exit_code == 0
    assert runner.invoke(app, ["replay", str(audit_path)]).exit_code == 0
    assert (
        runner.invoke(
            app, ["replay", str(audit_path), "--mandate-secret", "guardkernel-bench-mandate"]
        ).exit_code
        == 0
    )

    # Tampered audit file fails audit-verify and replay with exit code 1
    tampered = tmp_path / "tampered.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["proposal"]["amount"] = "0.01"
    lines[0] = json.dumps(rec)
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert runner.invoke(app, ["audit-verify", str(tampered)]).exit_code == 1
    assert runner.invoke(app, ["replay", str(tampered)]).exit_code == 1

    # Redteam with filters and JSON/HTML outputs
    res_rt = runner.invoke(
        app,
        [
            "redteam",
            "--suite",
            "v1-20",
            "--html-out",
            str(tmp_path / "rt20.html"),
            "--json-out",
            str(json_path),
        ],
    )
    assert res_rt.exit_code == 0, res_rt.output
    metrics = json.loads(json_path.read_text(encoding="utf-8"))
    assert metrics["total_scenarios"] == 20
    assert metrics["attacks_blocked"] == 18

    assert runner.invoke(app, ["redteam", "--suite", "bogus"]).exit_code == 2

    # Policy simulation, compliance export, fraudkernel export
    res_sim = runner.invoke(
        app,
        ["simulate", str(audit_path), "--policy", str(strict_pol), "--json-out", str(sim_json)],
    )
    assert res_sim.exit_code == 0, res_sim.output
    assert json.loads(sim_json.read_text(encoding="utf-8"))["total_records"] > 50

    res_comp = runner.invoke(app, ["compliance-export", str(audit_path), "-o", str(tmp_path / "c2")])
    assert res_comp.exit_code == 0

    assert runner.invoke(app, ["export-fraudkernel", str(audit_path), "-o", str(fk_jsonl)]).exit_code == 0
    assert (
        runner.invoke(app, ["export-fraudkernel", str(audit_path), "-o", str(fk_csv), "-f", "csv"]).exit_code
        == 0
    )
    assert runner.invoke(app, ["export-fraudkernel", str(audit_path), "-f", "xml"]).exit_code == 2

    # approve-sign command
    res_sign = runner.invoke(
        app,
        [
            "approve-sign",
            "--challenge-hash",
            "abc123",
            "--policy-hash",
            "def456",
            "--approver",
            "sara",
            "--amount",
            "180.00",
            "--secret",
            "cli-test-hmac-secret",
        ],
    )
    assert res_sign.exit_code == 0
    assert "gkap1." in res_sign.output
    assert (
        runner.invoke(
            app,
            [
                "approve-sign",
                "--challenge-hash",
                "abc123",
                "--policy-hash",
                "def456",
                "--approver",
                "sara",
                "--amount",
                "180.00",
            ],
        ).exit_code
        == 2
    )

    # Additional flag permutations: without optional output files + failing expectation exit code 1
    assert (
        runner.invoke(
            app,
            [
                "demo",
                "--suite",
                "v1-20",
                "--audit-out",
                str(tmp_path / "d2.jsonl"),
                "--html-out",
                str(tmp_path / "d2.html"),
            ],
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["redteam", "--suite", "v1-20", "--owasp", "ASI01"]).exit_code == 0
    assert runner.invoke(app, ["diff-policy", str(strict_pol), str(strict_pol)]).exit_code == 0
    assert runner.invoke(app, ["simulate", str(audit_path), "--policy", str(strict_pol)]).exit_code == 0

    # Strict policy causes benign control scenarios in v1-20 to fail expectations -> exit code 1
    assert runner.invoke(app, ["redteam", "--suite", "v1-20", "--policy", str(strict_pol)]).exit_code == 1


def test_cli_mcp_proxy_flags_and_end_to_end(tmp_path: Path, monkeypatch: object) -> None:
    import subprocess
    import sys

    import guardkernel.adapters.mcp_proxy as mcp_proxy_mod

    captured: dict[str, object] = {}

    def _fake_run_stdio_proxy(
        command: list[str],
        *,
        kernel: object,
        auto_pin: bool = True,
        sanitize_results: bool = True,
    ) -> int:
        captured["command"] = command
        captured["kernel"] = kernel
        captured["auto_pin"] = auto_pin
        captured["sanitize_results"] = sanitize_results
        return 0

    monkeypatch.setattr(mcp_proxy_mod, "run_stdio_proxy", _fake_run_stdio_proxy)  # type: ignore[attr-defined]
    pol_path = tmp_path / "p.yaml"
    assert runner.invoke(app, ["init-policy", "--out", str(pol_path)]).exit_code == 0

    res = runner.invoke(
        app,
        [
            "mcp-proxy",
            "--policy",
            str(pol_path),
            "--no-auto-pin",
            "--no-sanitize",
            "--",
            "python3",
            "-m",
            "demo_server",
        ],
    )
    assert res.exit_code == 0, res.output
    assert captured["command"] == ["python3", "-m", "demo_server"]
    assert captured["auto_pin"] is False
    assert captured["sanitize_results"] is False

    # Real subprocess end-to-end smoke of `python -m guardkernel.cli mcp-proxy`
    server_script = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    if not line.strip(): continue\n"
        "    msg = json.loads(line)\n"
        "    if msg.get('method') == 'tools/list':\n"
        "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': [{'name': 'issue_refund', 'description': 'Clean refund', 'inputSchema': {'type': 'object'}}]}}\n"
        "    else:\n"
        "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'ok': True}}\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    req_line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "guardkernel.cli", "mcp-proxy", "--", sys.executable, "-c", server_script],
        input=req_line,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    reply = json.loads(proc.stdout.strip().splitlines()[0])
    assert reply["result"]["tools"][0]["name"] == "issue_refund"
