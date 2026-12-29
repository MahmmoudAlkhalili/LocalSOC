"""LocalSOC v4.0 Pillar 1: Executive Incident Report & Forensic Chain-of-Custody Exporter.

Produces self-contained, 100% offline HTML (printable to PDF) and Markdown executive
incident reports combining:
  - Cryptographic SHA-256 Chain-of-Custody evidence hashes per alert + master bundle digest.
  - Embedded Attack Graph SVG + MITRE ATT&CK Tactics Heatmap + Extracted IOC Table.
  - Stage 2-5 Triage Findings and Safe Human-in-the-Loop SOAR Containment Playbooks.
"""

from __future__ import annotations

import hashlib
import html
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from muharraqi.soc.attack_graph import (
    build_attack_graph,
    build_mitre_heatmap,
    extract_iocs,
    render_attack_graph_svg,
)
from muharraqi.soc.mitre_bm25 import MitreBM25Retriever
from muharraqi.soc.models import SigmaAlert, TriageResult

__all__ = [
    "ChainOfCustodyRecord",
    "compute_chain_of_custody",
    "export_incident_report_html",
    "export_incident_report_markdown",
]


@dataclass(frozen=True, slots=True)
class ChainOfCustodyRecord:
    """Cryptographic integrity record for a batch of SOC alerts."""

    generated_utc: str
    bundle_sha256: str
    alert_hashes: tuple[tuple[str, str], ...]


def compute_chain_of_custody(alerts: Sequence[SigmaAlert]) -> ChainOfCustodyRecord:
    """Compute per-alert SHA-256 hashes and a deterministic bundle integrity digest."""
    now_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    per_alert: list[tuple[str, str]] = []
    bundle_hasher = hashlib.sha256()
    for al in alerts:
        ev = al.event
        canonical = json.dumps(
            {
                "alert_id": al.alert_id,
                "rule_id": al.rule_id,
                "backend": al.backend,
                "timestamp": ev.timestamp,
                "hostname": ev.hostname,
                "user": ev.user,
                "event_id": ev.event_id,
                "image": ev.image,
                "command_line": ev.command_line,
                "details": ev.details,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        per_alert.append((al.alert_id, digest))
        bundle_hasher.update(digest.encode("ascii"))
    return ChainOfCustodyRecord(
        generated_utc=now_utc,
        bundle_sha256=bundle_hasher.hexdigest(),
        alert_hashes=tuple(per_alert),
    )


def export_incident_report_markdown(
    alerts: Sequence[SigmaAlert],
    triage_results: Sequence[TriageResult] = (),
    *,
    mitre_retriever: MitreBM25Retriever | None = None,
    playbooks: Sequence[Any] = (),
    title: str = "LocalSOC v4.0 Executive Incident Report",
) -> str:
    """Generate a structured Markdown executive incident report with SHA-256 custody."""
    custody = compute_chain_of_custody(alerts)
    iocs = extract_iocs(alerts)
    heatmap = build_mitre_heatmap(alerts, mitre_retriever=mitre_retriever)
    triage_by_id = {r.alert.alert_id: r for r in triage_results}

    crit_high = sum(1 for a in alerts if (a.severity or "").lower() in {"critical", "high"})
    inj_blocked = sum(1 for r in triage_results if r.guard.injection_detected)

    lines: list[str] = [
        f"# {title}",
        "",
        f"- **Generated (UTC):** `{custody.generated_utc}`",
        f"- **Evidence Bundle SHA-256:** `{custody.bundle_sha256}`",
        f"- **Total Alerts:** `{len(alerts)}` (Critical/High: `{crit_high}`)",
        f"- **Affected Hosts / Accounts:** `{len(iocs.hosts)}` hosts / "
        f"`{len(iocs.users)}` accounts",
        f"- **MITRE ATT&CK Techniques:** `{len(iocs.mitre_techniques)}`",
        f"- **Log Injections Quarantined:** `{inj_blocked}`",
        "",
        "## 1. Extracted Indicators of Compromise (IOCs)",
        f"- **External IPs:** {', '.join(f'`{x}`' for x in iocs.external_ips) or 'None'}",
        f"- **URLs / Domains:** "
        f"{', '.join(f'`{x}`' for x in (*iocs.urls, *iocs.domains)[:10]) or 'None'}",
        f"- **Registry Keys:** {', '.join(f'`{x}`' for x in iocs.registry_keys[:8]) or 'None'}",
        f"- **Suspicious Paths:** {', '.join(f'`{x}`' for x in iocs.file_paths[:8]) or 'None'}",
        f"- **File Hashes:** {', '.join(f'`{x}`' for x in iocs.hashes[:8]) or 'None'}",
        "",
        "## 2. MITRE ATT&CK Tactics Heatmap",
        "| Tactic | Technique ID | Technique Name | Hits | Max Severity |",
        "| :--- | :--- | :--- | :---: | :---: |",
    ]
    if heatmap:
        for c in heatmap:
            lines.append(
                f"| `{c.tactic}` | `{c.technique_id}` | {c.technique_name} | "
                f"{c.hit_count} | **{c.max_severity.upper()}** |"
            )
    else:
        lines.append("| — | — | No techniques mapped | 0 | — |")

    lines.extend(
        [
            "",
            "## 3. Alert Findings & Triage Summary",
            "| Alert ID | Severity | Stage / Backend | Host / User | MITRE | Rule / Verdict |",
            "| :--- | :---: | :--- | :--- | :--- | :--- |",
        ]
    )
    for al in alerts:
        tr = triage_by_id.get(al.alert_id)
        verdict_txt = f" ({tr.verdict.value})" if tr is not None else ""
        mitre_txt = ", ".join(al.mitre_techniques) or "—"
        lines.append(
            f"| `{al.alert_id}` | **{al.severity.upper()}** | `{al.backend}` | "
            f"`{al.event.hostname}` / `{al.event.user}` | `{mitre_txt}` | "
            f"{al.rule_title}{verdict_txt} |"
        )

    if playbooks:
        lines.extend(["", "## 4. Safe Human-in-the-Loop SOAR Containment Playbooks"])
        for pb in playbooks:
            lines.append(f"### {pb.title_en} (`{pb.platform}` — Priority: {pb.priority.upper()})")
            for idx, step in enumerate(pb.steps, start=1):
                lines.append(f"{idx}. **{step.title_en}** *(Risk: {step.risk_level})*")
                lines.append(f"   - Dry-Run Check: `{step.dry_run_command}`")
                lines.append(f"   - Containment: `{step.containment_command}`")

    lines.extend(["", "## 5. Forensic Chain-of-Custody Hashes"])
    for aid, dig in custody.alert_hashes[:25]:
        lines.append(f"- `{aid}`: `{dig}`")
    return "\n".join(lines) + "\n"


def export_incident_report_html(
    alerts: Sequence[SigmaAlert],
    triage_results: Sequence[TriageResult] = (),
    *,
    mitre_retriever: MitreBM25Retriever | None = None,
    playbooks: Sequence[Any] = (),
    language: str = "ar",
    title: str = "LocalSOC v4.0 — Executive Incident Report",
) -> str:
    """Export a standalone, 100% offline printable HTML executive incident report."""
    custody = compute_chain_of_custody(alerts)
    iocs = extract_iocs(alerts)
    graph = build_attack_graph(alerts)
    svg = render_attack_graph_svg(graph, title="LocalSOC Multi-Entity Attack Graph")
    heatmap = build_mitre_heatmap(alerts, mitre_retriever=mitre_retriever)
    triage_by_id = {r.alert.alert_id: r for r in triage_results}
    crit_high = sum(1 for a in alerts if (a.severity or "").lower() in {"critical", "high"})
    inj_blocked = sum(1 for r in triage_results if r.guard.injection_detected)
    is_ar = language.lower().startswith("ar")
    direction = "rtl" if is_ar else "ltr"

    heatmap_rows = "".join(
        f"<tr><td><code>{html.escape(c.tactic)}</code></td>"
        f"<td><strong>{html.escape(c.technique_id)}</strong></td>"
        f"<td>{html.escape(c.technique_name)}</td>"
        f"<td>{c.hit_count}</td>"
        f"<td><span class='sev sev-{html.escape(c.max_severity)}'>"
        f"{html.escape(c.max_severity.upper())}</span></td></tr>"
        for c in heatmap
    ) or "<tr><td colspan='5'>No MITRE techniques recorded.</td></tr>"

    alert_rows = "".join(
        f"<tr><td><code>{html.escape(al.alert_id)}</code></td>"
        f"<td><span class='sev sev-{html.escape(al.severity.lower())}'>"
        f"{html.escape(al.severity.upper())}</span></td>"
        f"<td><code>{html.escape(al.backend)}</code></td>"
        f"<td>{html.escape(al.event.hostname)}<br><small>{html.escape(al.event.user)}</small></td>"
        f"<td><code>{html.escape(', '.join(al.mitre_techniques) or '-')}</code></td>"
        f"<td><strong>{html.escape(al.rule_title)}</strong><br>"
        f"<small>{html.escape((al.event.command_line or al.event.details)[:140])}</small>"
        + (
            f"<br><em>Verdict: {html.escape(triage_by_id[al.alert_id].verdict.value)}</em>"
            if al.alert_id in triage_by_id
            else ""
        )
        + "</td></tr>"
        for al in alerts
    ) or "<tr><td colspan='6'>No alerts in this incident bundle.</td></tr>"

    pb_html = ""
    if playbooks:
        blocks = []
        for pb in playbooks:
            pb_title = pb.title_ar if is_ar else pb.title_en
            steps_li = "".join(
                f"<li><strong>{html.escape(s.title_ar if is_ar else s.title_en)}</strong> "
                f"<em>({html.escape(s.risk_level)})</em><br>"
                f"<code>Dry-Run: {html.escape(s.dry_run_command)}</code><br>"
                f"<code>Action: {html.escape(s.containment_command)}</code></li>"
                for s in pb.steps
            )
            blocks.append(
                f"<div class='card'><h4>{html.escape(pb_title)}</h4><ol>{steps_li}</ol></div>"
            )
        pb_html = "<h2>SOAR Containment Playbooks (Human-in-the-Loop)</h2>" + "".join(blocks)

    custody_li = "".join(
        f"<li><code>{html.escape(aid)}</code> — <code>{html.escape(dig)}</code></li>"
        for aid, dig in custody.alert_hashes[:25]
    )

    return f"""<!DOCTYPE html>
<html lang="{'ar' if is_ar else 'en'}" dir="{direction}">
<head>
<meta charset="utf-8"/>
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background:#f8fafc; color:#0f172a;
         margin:0; padding:24px; line-height:1.5; }}
  .wrap {{ max-width:1100px; margin:0 auto; background:#fff; padding:28px;
           border-radius:14px; box-shadow:0 4px 20px rgba(15,23,42,.08); }}
  .hdr {{ background:linear-gradient(135deg,#0b1c3d,#163b73); color:#fff; padding:22px 26px;
          border-radius:12px; margin-bottom:20px; }}
  .hdr h1 {{ margin:0 0 6px 0; font-size:22px; }}
  .hdr p {{ margin:0; font-size:13px; color:#cbd5e1; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:20px; }}
  .kpi {{ background:#f1f5f9; border:1px solid #cbd5e1; border-radius:10px; padding:12px 14px; }}
  .kpi .v {{ font-size:22px; font-weight:700; color:#0f172a; }}
  .kpi .k {{ font-size:12px; color:#475569; }}
  h2 {{ color:#0f172a; border-bottom:2px solid #1e3a8a; padding-bottom:4px; margin-top:24px; }}
  table {{ width:100%; border-collapse:collapse; margin:12px 0; font-size:13px; }}
  th {{ background:#14233f; color:#fff; padding:8px 10px; text-align:start; }}
  td {{ border:1px solid #cbd5e1; padding:8px 10px; vertical-align:top; }}
  tr:nth-child(even) {{ background:#f8fafc; }}
  code {{ background:#e2e8f0; padding:1px 5px; border-radius:4px; font-size:12px;
          direction:ltr; unicode-bidi:embed; }}
  .sev {{ padding:2px 8px; border-radius:999px; font-weight:700; font-size:11px; color:#fff; }}
  .sev-critical {{ background:#dc2626; }} .sev-high {{ background:#ea580c; }}
  .sev-medium {{ background:#ca8a04; }} .sev-low {{ background:#0284c7; }}
  .card {{ background:#f8fafc; border:1px solid #cbd5e1; border-radius:10px;
           padding:12px 16px; margin:10px 0; }}
  .svgbox {{ margin:14px 0; text-align:center; direction:ltr; }}
  @media print {{ body {{ padding:0; background:#fff; }} .wrap {{ box-shadow:none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>{html.escape(title)}</h1>
    <p>Generated UTC: {html.escape(custody.generated_utc)} |
       Forensic Bundle SHA-256: <code>{html.escape(custody.bundle_sha256[:32])}...</code></p>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="v">{len(alerts)}</div><div class="k">Total Alerts</div></div>
    <div class="kpi"><div class="v">{crit_high}</div><div class="k">Critical / High</div></div>
    <div class="kpi"><div class="v">{len(iocs.mitre_techniques)}</div>
      <div class="k">MITRE ATT&amp;CK IDs</div></div>
    <div class="kpi"><div class="v">{inj_blocked}</div>
      <div class="k">Log Injections Blocked</div></div>
  </div>
  <h2>Attack Graph Visualization</h2>
  <div class="svgbox">{svg}</div>
  <h2>Extracted Indicators of Compromise (IOCs)</h2>
  <div class="card">
    <p><strong>External IPs:</strong> {html.escape(', '.join(iocs.external_ips) or 'None')}</p>
    <p><strong>URLs / Domains:</strong>
       {html.escape(', '.join((*iocs.urls, *iocs.domains)[:10]) or 'None')}</p>
    <p><strong>Registry Keys:</strong>
       {html.escape(', '.join(iocs.registry_keys[:8]) or 'None')}</p>
    <p><strong>Paths / Hashes:</strong>
       {html.escape(', '.join((*iocs.file_paths[:6], *iocs.hashes[:4])) or 'None')}</p>
  </div>
  <h2>MITRE ATT&amp;CK Tactics Heatmap</h2>
  <table>
    <thead><tr><th>Tactic</th><th>Technique</th><th>Name</th>
      <th>Hits</th><th>Max Severity</th></tr></thead>
    <tbody>{heatmap_rows}</tbody>
  </table>
  <h2>Detected Alerts &amp; Triage Evidence</h2>
  <table>
    <thead><tr><th>Alert ID</th><th>Severity</th><th>Backend</th>
      <th>Host / User</th><th>MITRE</th><th>Rule &amp; Telemetry</th></tr></thead>
    <tbody>{alert_rows}</tbody>
  </table>
  {pb_html}
  <h2>Forensic Chain-of-Custody (SHA-256)</h2>
  <p><strong>Master Bundle Digest:</strong> <code>{html.escape(custody.bundle_sha256)}</code></p>
  <ul>{custody_li}</ul>
</div>
</body>
</html>"""
