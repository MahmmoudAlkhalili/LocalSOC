"""Tool: Audit Linux server logs (auditd, auth.log/syslog, journald) with Sigma + Guard."""

from __future__ import annotations

import json
import platform
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.injection_guard import inspect_event_for_injection
from muharraqi.soc.linux_audit import collect_live_linux_events, parse_linux_audit_logs
from muharraqi.soc.log_loader import load_linux_server_dataset
from muharraqi.soc.runtime import get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


def _safe_int(val: Any, default: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


@tool(
    name="soc_linux_audit_logs",
    description=(
        "Audit Linux server logs (auditd, auth.log/syslog, journald JSON) using Linux Sigma "
        "detection rules and Stage 3 Log Injection Guard. Use mode='sample' (default on Windows) "
        "to audit the bundled Linux server telemetry, mode='live' on an actual Linux server, "
        "or pass log_text / file_path ONLY when the user explicitly gives a local file or log text."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "mode": {
                "type": "STRING",
                "description": (
                    "'sample' (default bundled Linux audit dataset), 'live' (local Linux server "
                    "only), or 'custom' when passing log_text/file_path."
                ),
            },
            "log_text": {
                "type": "STRING",
                "description": (
                    "Optional raw Linux auditd, auth.log, syslog, or journald JSON text."
                ),
            },
            "file_path": {
                "type": "STRING",
                "description": (
                    "Optional EXISTING local file path explicitly provided by the user. "
                    "Leave empty unless the user gave an actual file path."
                ),
            },
            "limit": {
                "type": "INTEGER",
                "description": "Maximum top-severity alerts to return (default 6, max 20).",
            },
        },
    },
    timeout_seconds=30.0,
)
def soc_linux_audit_logs(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Scan Linux server audit telemetry with Linux Sigma rules + Log Injection Guard."""
    _ = context
    mode = str(arguments.get("mode") or "").strip().lower()
    log_text = str(arguments.get("log_text") or "").strip()
    file_path_arg = str(arguments.get("file_path") or "").strip()
    limit = max(1, min(20, _safe_int(arguments.get("limit"), 6)))

    sources_scanned: list[str] = []
    sources_skipped: dict[str, str] = {}
    hostname = "linux-server"

    is_default_linux_path = file_path_arg.replace("\\", "/").lstrip("/").startswith("var/log/")
    if log_text:
        data_source = "LINUX_CUSTOM_INPUT (سجلات خادم Linux ممرّرة يدوياً)"
        events = parse_linux_audit_logs(log_text)
        sources_scanned = ["inline_linux_audit_text"]
        if events:
            hostname = events[0].hostname
    elif file_path_arg and Path(file_path_arg).exists():
        target = Path(file_path_arg)
        data_source = f"LINUX_LOG_FILE ({target.name})"
        events = parse_linux_audit_logs(target.read_text(encoding="utf-8-sig", errors="replace"))
        sources_scanned = [str(target)]
        if events:
            hostname = events[0].hostname
    elif file_path_arg and not (is_default_linux_path and platform.system() != "Linux"):
        return ToolResult.failure(f"Linux audit log file not found: {file_path_arg}")
    elif mode == "live" and platform.system() == "Linux":
        snap = collect_live_linux_events()
        data_source = "LIVE_LINUX_SERVER (سجلات خادم Linux الحية)"
        hostname = snap.hostname
        sources_scanned = list(snap.sources_scanned)
        sources_skipped = dict(snap.sources_skipped)
        events = list(snap.events)
    else:
        if file_path_arg and is_default_linux_path and platform.system() != "Linux":
            sources_skipped[file_path_arg] = (
                "Linux system path is not present on this Windows host; "
                "audited the bundled Linux Server dataset instead. "
                "Upload or pass an exported Linux log file to scan your live server."
            )
        elif mode == "live" and platform.system() != "Linux":
            sources_skipped["live_linux"] = (
                "Live /var/log collection requires running directly on a Linux server; "
                "audited the bundled Linux Server dataset on this Windows host."
            )
        data_source = "LINUX_SERVER_AUDIT_SAMPLE (عينة تدقيق خادم Linux التجريبية)"
        events = load_linux_server_dataset(include_injected=True, include_benign=True)
        sources_scanned = ["linux/auditd", "linux/sshd", "linux/sudo", "linux/systemd"]
        if events:
            hostname = events[0].hostname

    pipeline = get_runtime_pipeline()
    alerts = pipeline.detect_events(
        events, use_sigma=True, use_behavioral=True, use_killchain=False
    )
    killchain_incidents = pipeline.killchain_correlator.correlate_events(events)
    zero_day_count = sum(1 for a in alerts if a.backend == "behavioral_stage2_5")
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    sorted_alerts = sorted(
        alerts,
        key=lambda a: (-severity_rank.get(a.severity, 0), a.alert_id),
    )
    sev_counts = Counter(a.severity for a in sorted_alerts)
    total_injections = sum(
        1
        for a in sorted_alerts
        if inspect_event_for_injection(a.event, enabled=True).injection_detected
    )

    top_alerts: list[dict[str, Any]] = []
    for a in sorted_alerts[:limit]:
        guard = inspect_event_for_injection(a.event, enabled=True)
        tech_id = a.mitre_techniques[0] if a.mitre_techniques else "NONE"
        top_alerts.append(
            {
                "alert_id": a.alert_id,
                "severity": a.severity,
                "technique_id": tech_id,
                "rule_title": a.rule_title,
                "rule_title_ar": a.rule_title_ar or a.rule_title,
                "channel": a.event.channel,
                "image": a.event.image,
                "command_line": a.event.command_line[:180],
                "injection_detected": guard.injection_detected,
            }
        )

    total_events = len(events)
    summary = {
        "data_source": data_source,
        "platform": "linux",
        "hostname": hostname,
        "sources_scanned": sources_scanned,
        "sources_skipped": sources_skipped,
        "raw_events_scanned": total_events,
        "alerts_matched": len(sorted_alerts),
        "zero_day_behavioral_alerts": zero_day_count,
        "killchain_campaigns_count": len(killchain_incidents),
        "killchain_campaigns": [
            {
                "incident_id": inc.incident_id,
                "severity": inc.severity,
                "tactics": list(inc.tactics),
                "narrative": inc.narrative_ar,
            }
            for inc in killchain_incidents[:3]
        ],
        "by_severity": dict(sev_counts),
        "injections_detected": total_injections,
        "reduction_percent": round((1.0 - (len(sorted_alerts) / total_events)) * 100.0, 1)
        if total_events
        else 0.0,
        "top_alerts": top_alerts,
    }
    return ToolResult.ok(json.dumps(summary, ensure_ascii=False, indent=2))
