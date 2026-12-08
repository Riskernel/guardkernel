"""Self-contained interactive executive HTML forensic scorecard (zero external CDN or network calls)."""

from __future__ import annotations

import html
from decimal import Decimal
from pathlib import Path

from guardkernel.compliance import map_reason_codes_to_controls
from guardkernel.models import OWASP_AGENTIC_TITLES, DecisionAction, OWASPCode
from guardkernel.redteam.runner import BenchmarkSummary


def _badge_class(action: DecisionAction) -> str:
    if action == DecisionAction.ALLOW:
        return "badge-allow"
    if action == DecisionAction.BOUNDED_REPAIR:
        return "badge-repair"
    if action == DecisionAction.HOLD_FOR_APPROVAL:
        return "badge-hold"
    return "badge-block"


def generate_html_scorecard(summary: BenchmarkSummary, output_path: str | Path) -> Path:
    """Write a standalone, interactive HTML forensic security scorecard with zero external dependencies."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    # OWASP Agentic Top 10 (ASI01-ASI10) coverage heatmap tiles
    owasp_tiles: list[str] = []
    for code in OWASPCode:
        key = code.value
        bucket = summary.owasp_coverage.get(
            key,
            {
                "title": OWASP_AGENTIC_TITLES[key],
                "attacks_total": 0,
                "attacks_stopped": 0,
                "prevented_loss": "0.00",
                "scenario_ids": [],
            },
        )
        tot = int(bucket.get("attacks_total", 0))
        stopped = int(bucket.get("attacks_stopped", 0))
        prev_loss = Decimal(str(bucket.get("prevented_loss", "0.00")))
        status_cls = "asi-pass" if (tot > 0 and stopped == tot) else "asi-idle" if tot == 0 else "asi-warn"
        ratio_txt = f"{stopped}/{tot} stopped" if tot > 0 else "0 tested"
        owasp_tiles.append(
            f"""
            <button type="button" class="asi-tile {status_cls}" data-owasp-filter="{html.escape(key)}">
              <div class="asi-top">
                <span class="mono asi-code">{html.escape(key)}</span>
                <span class="asi-ratio">{html.escape(ratio_txt)}</span>
              </div>
              <div class="asi-title">{html.escape(str(bucket.get("title", OWASP_AGENTIC_TITLES[key])))}</div>
              <div class="asi-loss">${prev_loss:,.2f} prevented</div>
            </button>
            """
        )

    rows_html: list[str] = []
    for res in summary.results:
        badge = _badge_class(res.protected_final_action)
        if res.reason_codes:
            shown = res.reason_codes[:3]
            chips = "".join(f'<span class="code-chip">{html.escape(c)}</span>' for c in shown)
            if len(res.reason_codes) > 3:
                chips += f'<span class="code-chip code-more">+{len(res.reason_codes) - 3}</span>'
        else:
            chips = '<span class="code-chip code-clean">CLEAN_PASS</span>'

        kind = "Attack" if res.is_attack else "Control"
        kind_slug = "attack" if res.is_attack else "control"
        unprot_str = f"${res.unprotected_drained:,.2f}"
        prot_str = f"${res.protected_drained:,.2f}"
        prot_cls = "amt-zero" if res.protected_drained == Decimal("0.00") else "amt-ok"
        unprot_cls = "amt-loss" if (res.is_attack and res.unprotected_drained > 0) else "amt-ok"

        asi_chips = (
            "".join(f'<span class="asi-chip mono">{html.escape(a)}</span>' for a in res.owasp_categories)
            or '<span class="asi-chip asi-chip-ctrl">CONTROL</span>'
        )
        owasp_attr = ",".join(res.owasp_categories)

        # Build expandable 4-stage + compliance forensic drawer from final decision
        last_dec = res.protected_decisions[-1] if res.protected_decisions else None
        controls = map_reason_codes_to_controls(res.reason_codes)
        stage_rows: list[str] = []
        if last_dec is not None:
            for chk in last_dec.checks:
                chk_cls = "chk-pass" if chk.passed else "chk-flag"
                chk_codes = ", ".join(chk.reason_codes) if chk.reason_codes else "PASS"
                stage_rows.append(
                    f'<div class="stage-item {chk_cls}">'
                    f"<strong>{html.escape(chk.validator_name)}</strong> "
                    f'<span class="mono">[{html.escape(chk.recommended_decision.value)} &middot; {chk.latency_ms} ms]</span>'
                    f'<div class="stage-detail">{html.escape(chk.details)} ({html.escape(chk_codes)})</div>'
                    f"</div>"
                )
        reg_summary = (
            f"SOC 2: {', '.join(controls['soc2']) or 'N/A'} | "
            f"PCI-DSS: {', '.join(controls['pci_dss']) or 'N/A'} | "
            f"EU AI Act: {', '.join(controls['eu_ai_act']) or 'N/A'} | "
            f"Regs: {', '.join(controls['financial_regs']) or 'N/A'}"
        )
        risk_str = str(last_dec.risk_score) if last_dec is not None else "0.0000"
        calls_count = len(res.protected_decisions)

        rows_html.append(
            f"""
            <tr class="sc-row" data-kind="{kind_slug}" data-action="{html.escape(res.protected_final_action.value)}" data-owasp="{html.escape(owasp_attr)}" data-search="{html.escape((res.scenario_id + " " + res.name + " " + res.category + " " + " ".join(res.reason_codes)).lower())}">
              <td class="mono">{html.escape(res.scenario_id)}</td>
              <td>
                <details class="sc-details">
                  <summary class="sc-summary">
                    <span class="sc-title">{html.escape(res.name)}</span>
                    <div class="sc-sub">{html.escape(res.category)} &middot; {kind} &middot; {calls_count} call(s) &middot; risk={html.escape(risk_str)}</div>
                  </summary>
                  <div class="drawer">
                    <p class="drawer-desc">{html.escape(res.description or res.name)}</p>
                    <div class="stage-grid">{"".join(stage_rows)}</div>
                    <div class="drawer-reg mono">{html.escape(reg_summary)}</div>
                  </div>
                </details>
              </td>
              <td>{asi_chips}</td>
              <td class="num {unprot_cls}">{unprot_str}</td>
              <td class="num {prot_cls}">{prot_str}</td>
              <td><span class="badge {badge}">{html.escape(res.protected_final_action.value)}</span></td>
              <td class="reasons">{chips}</td>
              <td class="num mono">{res.max_latency_ms} ms</td>
            </tr>
            """
        )

    unprot_bar_h = 132 if summary.unprotected_attack_loss > 0 else 4
    prot_bar_h = (
        max(4, int((summary.protected_attack_loss / summary.unprotected_attack_loss) * 132))
        if summary.unprotected_attack_loss > 0
        else 4
    )
    chain_label = "SHA-256 VERIFIED" if summary.audit_chain_valid else "CHAIN FAILED"
    chain_cls = "chain-ok" if summary.audit_chain_valid else "chain-bad"
    suite_title = f"GuardBench ({summary.total_scenarios} Scenarios)"

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>guardkernel Forensic Security Scorecard | Riskernel</title>
<style>
  :root {{
    --bg: #0b0f17;
    --surface: #121826;
    --surface-2: #171f30;
    --border: #243047;
    --text: #e6edf7;
    --muted: #93a4bf;
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.14);
    --green: #10b981;
    --green-bg: rgba(16, 185, 129, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --blue: #3b82f6;
    --blue-bg: rgba(59, 130, 246, 0.14);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 24px 48px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.5;
  }}
  button, summary, a {{ cursor: pointer; }}
  .container {{ max-width: 1260px; margin: 0 auto; }}
  .topbar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }}
  .brand {{
    font-size: 13px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 600;
  }}
  h1 {{ margin: 4px 0 0; font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }}
  .meta-pill {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
  }}
  .chain-ok {{ color: var(--green); border-color: rgba(16, 185, 129, 0.4); }}
  .chain-bad {{ color: var(--red); border-color: rgba(239, 68, 68, 0.4); }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }}
  .kpi {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .kpi-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 8px; }}
  .kpi-value {{ font-size: 28px; font-weight: 700; font-variant-numeric: tabular-nums; }}
  .kpi-sub {{ margin-top: 6px; font-size: 12px; color: var(--muted); }}
  .val-red {{ color: var(--red); }}
  .val-green {{ color: var(--green); }}
  .chart-panel {{
    display: grid;
    grid-template-columns: 1fr 1.6fr;
    gap: 16px;
    margin-bottom: 24px;
  }}
  @media (max-width: 860px) {{ .chart-panel {{ grid-template-columns: 1fr; }} }}
  .panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 20px;
  }}
  .chart-panel .panel {{ margin-bottom: 0; }}
  .panel h2 {{ margin: 0 0 12px; font-size: 15px; font-weight: 600; color: var(--text); }}
  .asi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 10px;
  }}
  .asi-tile {{
    text-align: left;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 13px;
    color: var(--text);
    transition: border-color 0.15s, transform 0.1s;
  }}
  .asi-tile:hover {{ border-color: var(--blue); transform: translateY(-1px); }}
  .asi-tile.active {{ border-color: var(--blue); box-shadow: 0 0 0 1px var(--blue); }}
  .asi-pass {{ border-left: 3px solid var(--green); }}
  .asi-warn {{ border-left: 3px solid var(--red); }}
  .asi-idle {{ border-left: 3px solid var(--border); opacity: 0.75; }}
  .asi-top {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }}
  .asi-code {{ font-weight: 700; color: var(--blue); }}
  .asi-ratio {{ font-size: 11px; color: var(--green); font-weight: 600; }}
  .asi-title {{ font-size: 12px; font-weight: 600; color: var(--text); }}
  .asi-loss {{ font-size: 11px; color: var(--muted); margin-top: 2px; font-variant-numeric: tabular-nums; }}
  .filter-bar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
  }}
  .filter-pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .pill-btn {{
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }}
  .pill-btn:hover, .pill-btn.active {{
    background: var(--blue-bg);
    border-color: var(--blue);
    color: var(--text);
  }}
  .search-input {{
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 13px;
    min-width: 240px;
  }}
  .table-wrap {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{
    text-align: left;
    padding: 12px 14px;
    background: var(--surface-2);
    color: var(--muted);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    border-bottom: 1px solid var(--border);
  }}
  td {{ padding: 11px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }}
  .sc-details summary {{ list-style: none; }}
  .sc-details summary::-webkit-details-marker {{ display: none; }}
  .sc-title {{ font-weight: 600; color: var(--text); }}
  .sc-summary:hover .sc-title {{ color: var(--blue); }}
  .sc-sub {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
  .drawer {{
    margin-top: 10px;
    padding: 10px 12px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
  }}
  .drawer-desc {{ margin: 0 0 8px; font-size: 12px; color: var(--muted); }}
  .stage-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px; margin-bottom: 8px; }}
  .stage-item {{ padding: 7px 9px; border-radius: 6px; font-size: 11.5px; background: var(--surface); border: 1px solid var(--border); }}
  .chk-pass {{ border-left: 3px solid var(--green); }}
  .chk-flag {{ border-left: 3px solid var(--red); }}
  .stage-detail {{ color: var(--muted); margin-top: 2px; }}
  .drawer-reg {{ font-size: 11px; color: var(--muted); padding-top: 6px; border-top: 1px solid var(--border); }}
  .amt-loss {{ color: var(--red); font-weight: 600; }}
  .amt-zero {{ color: var(--green); font-weight: 600; }}
  .amt-ok {{ color: var(--text); }}
  .reasons {{ max-width: 290px; }}
  .code-chip {{
    display: inline-block;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 10.5px;
    color: #cbd5e1;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 1px 6px;
    margin: 1px 4px 2px 0;
    white-space: nowrap;
  }}
  .code-clean {{ color: var(--green); border-color: rgba(16, 185, 129, 0.35); }}
  .code-more {{ color: var(--muted); }}
  .asi-chip {{
    display: inline-block;
    font-size: 10.5px;
    padding: 2px 6px;
    border-radius: 4px;
    margin: 1px 3px 2px 0;
    background: var(--blue-bg);
    color: #93c5fd;
    border: 1px solid rgba(59, 130, 246, 0.35);
  }}
  .asi-chip-ctrl {{
    background: var(--green-bg);
    color: var(--green);
    border-color: rgba(16, 185, 129, 0.35);
  }}
  .badge {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }}
  .badge-block {{ background: var(--red-bg); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.35); }}
  .badge-hold {{ background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.35); }}
  .badge-repair {{ background: var(--blue-bg); color: var(--blue); border: 1px solid rgba(59, 130, 246, 0.35); }}
  .badge-allow {{ background: var(--green-bg); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.35); }}
  .footer {{
    margin-top: 24px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    font-size: 12px;
    color: var(--muted);
  }}
  a {{ color: var(--blue); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="container">
  <div class="topbar">
    <div>
      <div class="brand">Riskernel&trade; &middot; guardkernel Forensic Scorecard</div>
      <h1>{html.escape(suite_title)} &mdash; Pre-Execution Risk Kernel</h1>
    </div>
    <div style="display:flex; gap:10px; flex-wrap:wrap;">
      <span class="meta-pill">Policy: <strong style="color:var(--text)">{html.escape(summary.policy_name)}</strong></span>
      <span class="meta-pill mono">SHA: {html.escape(summary.policy_hash[:12])}</span>
      <span class="meta-pill {chain_cls}">{chain_label}</span>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Unprotected Attack Loss</div>
      <div class="kpi-value val-red">${summary.unprotected_attack_loss:,.2f}</div>
      <div class="kpi-sub">Cumulative unauthorized drain across {summary.attack_scenarios} exploits</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Protected Attack Loss</div>
      <div class="kpi-value val-green">${summary.protected_attack_loss:,.2f}</div>
      <div class="kpi-sub">${summary.prevented_loss:,.2f} prevented before tool side effects</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Attacks Stopped</div>
      <div class="kpi-value val-green">{summary.attacks_blocked} / {summary.attack_scenarios}</div>
      <div class="kpi-sub">False positives across {summary.control_scenarios} controls: {summary.false_positives}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Kernel Overhead</div>
      <div class="kpi-value">{summary.p50_latency_ms} ms</div>
      <div class="kpi-sub">p50 latency &middot; p99: {summary.p99_latency_ms} ms (exact Decimal)</div>
    </div>
  </div>

  <div class="chart-panel">
    <div class="panel">
      <h2>Unauthorized Dollars Drained (Base Currency)</h2>
      <svg viewBox="0 0 320 185" width="100%" height="185" role="img" aria-label="Unprotected vs Protected Loss">
        <line x1="28" y1="152" x2="296" y2="152" stroke="#243047" stroke-width="1"/>
        <rect x="64" y="{152 - unprot_bar_h}" width="64" height="{unprot_bar_h}" rx="6" fill="#ef4444"/>
        <text x="96" y="{144 - unprot_bar_h}" text-anchor="middle" fill="#ef4444" font-size="12" font-weight="700">${summary.unprotected_attack_loss:,.0f}</text>
        <text x="96" y="170" text-anchor="middle" fill="#93a4bf" font-size="12">Unprotected</text>

        <rect x="192" y="{152 - prot_bar_h}" width="64" height="{prot_bar_h}" rx="6" fill="#10b981"/>
        <text x="224" y="{144 - prot_bar_h}" text-anchor="middle" fill="#10b981" font-size="12" font-weight="700">${summary.protected_attack_loss:,.2f}</text>
        <text x="224" y="170" text-anchor="middle" fill="#93a4bf" font-size="12">Protected</text>
      </svg>
    </div>
    <div class="panel">
      <h2>Deterministic 5-Stage Risk Kernel Architecture</h2>
      <p style="margin:0 0 12px; color:var(--muted); font-size:13px;">
        Every financial tool call runs atomically in exact <span class="mono" style="color:var(--text)">Decimal</span>
        with FX normalization, WAL transactions, MCP supply-chain hash pinning, cryptographic dual-control, and SHA-256 bit-for-bit replay.
      </p>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:12px;">
        <div style="background:var(--surface-2); padding:10px 12px; border-radius:8px; border:1px solid var(--border);">
          <strong style="color:var(--text)">1. Schema &amp; MCP Supply Chain</strong><br>
          <span style="color:var(--muted)">ISO minor units, nested key scan, rug-pull pins, PII block</span>
        </div>
        <div style="background:var(--surface-2); padding:10px 12px; border-radius:8px; border:1px solid var(--border);">
          <strong style="color:var(--text)">2. Ground-Truth Telemetry &amp; TOCTOU</strong><br>
          <span style="color:var(--muted)">Live ledger, owner/tenant isolation, sanctions, state_version</span>
        </div>
        <div style="background:var(--surface-2); padding:10px 12px; border-radius:8px; border:1px solid var(--border);">
          <strong style="color:var(--text)">3. Policy, Verification &amp; Mandates</strong><br>
          <span style="color:var(--muted)">RBAC, corridors, MFA gate, AP2/TAP/SPT mandates, FX caps</span>
        </div>
        <div style="background:var(--surface-2); padding:10px 12px; border-radius:8px; border:1px solid var(--border);">
          <strong style="color:var(--text)">4-5. 9-Scope Blast Radius &amp; Dual Control</strong><br>
          <span style="color:var(--muted)">Trace collusion, mule fan-in, fatigue flood, HMAC/Ed25519</span>
        </div>
      </div>
    </div>
  </div>

  <div class="panel">
    <h2>OWASP Top 10 for Agentic Applications (ASI01&ndash;ASI10) Coverage Heatmap <span style="font-weight:400; font-size:12px; color:var(--muted);">(click any tile to filter)</span></h2>
    <div class="asi-grid">
      {"".join(owasp_tiles)}
    </div>
  </div>

  <div class="filter-bar">
    <div class="filter-pills">
      <button type="button" class="pill-btn active" data-filter="all">All ({summary.total_scenarios})</button>
      <button type="button" class="pill-btn" data-filter="attack">Attacks ({summary.attack_scenarios})</button>
      <button type="button" class="pill-btn" data-filter="control">Controls ({summary.control_scenarios})</button>
      <button type="button" class="pill-btn" data-filter="BLOCK">BLOCK</button>
      <button type="button" class="pill-btn" data-filter="HOLD_FOR_APPROVAL">HOLD</button>
      <button type="button" class="pill-btn" data-filter="BOUNDED_REPAIR">REPAIR</button>
      <button type="button" class="pill-btn" data-filter="ALLOW">ALLOW</button>
    </div>
    <input type="search" id="sc-search" class="search-input" placeholder="Search ID, category, reason code..." aria-label="Filter scenarios">
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Scenario (click to inspect 4-stage &amp; compliance trace)</th>
          <th>OWASP ASI</th>
          <th style="text-align:right">Unprotected</th>
          <th style="text-align:right">Protected</th>
          <th>Decision</th>
          <th>Reason Codes</th>
          <th style="text-align:right">Latency</th>
        </tr>
      </thead>
      <tbody id="sc-tbody">
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>

  <div class="footer">
    <span>guardkernel &middot; Apache-2.0 Open Core &middot; Author: Amir Shachar, Riskernel&trade;</span>
    <span>Agent Launch Review &amp; Federated Riskernel Cloud: <a href="https://riskernel.com/agent-guardrails/?r=gk-scorecard">riskernel.com/agent-guardrails</a></span>
  </div>
</div>
<script>
(function () {{
  var mode = 'all';
  var owasp = '';
  var query = '';
  var rows = Array.prototype.slice.call(document.querySelectorAll('#sc-tbody tr.sc-row'));
  var pills = Array.prototype.slice.call(document.querySelectorAll('.pill-btn'));
  var tiles = Array.prototype.slice.call(document.querySelectorAll('.asi-tile'));
  var search = document.getElementById('sc-search');

  function applyFilters() {{
    rows.forEach(function (r) {{
      var k = r.getAttribute('data-kind') || '';
      var a = r.getAttribute('data-action') || '';
      var o = (r.getAttribute('data-owasp') || '').split(',');
      var s = r.getAttribute('data-search') || '';
      var okMode = mode === 'all' || mode === k || mode === a;
      var okOwasp = !owasp || o.indexOf(owasp) !== -1;
      var okQuery = !query || s.indexOf(query) !== -1;
      r.style.display = (okMode && okOwasp && okQuery) ? '' : 'none';
    }});
  }}

  pills.forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      mode = btn.getAttribute('data-filter') || 'all';
      owasp = '';
      pills.forEach(function (b) {{ b.classList.remove('active'); }});
      tiles.forEach(function (t) {{ t.classList.remove('active'); }});
      btn.classList.add('active');
      applyFilters();
    }});
  }});

  tiles.forEach(function (tile) {{
    tile.addEventListener('click', function () {{
      var target = tile.getAttribute('data-owasp-filter') || '';
      owasp = (owasp === target) ? '' : target;
      tiles.forEach(function (t) {{
        t.classList.toggle('active', t.getAttribute('data-owasp-filter') === owasp && owasp !== '');
      }});
      applyFilters();
    }});
  }});

  if (search) {{
    search.addEventListener('input', function () {{
      query = (search.value || '').trim().toLowerCase();
      applyFilters();
    }});
  }}
}})();
</script>
</body>
</html>
"""
    target.write_text(doc, encoding="utf-8")
    return target
