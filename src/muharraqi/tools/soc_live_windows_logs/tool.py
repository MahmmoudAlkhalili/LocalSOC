"""Tool: Scan real, live Windows Event Logs on this local machine with Sigma + Injection Guard."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.injection_guard import inspect_event_for_injection
from muharraqi.soc.live_windows import collect_live_windows_events
from muharraqi.soc.runtime import get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_live_windows_logs",
    description=(
        "Read and scan REAL LIVE Windows Event Logs from THIS local computer "
        "(PowerShell, Windows Defender, System, Sysmon if installed, Security if elevated) "
        "using Sigma detection rules and the Log Injection Guard. Call this whenever the "
        "user asks to monitor or inspect their own real PC logs ('راقب السجلات', 'افحص جهازي')."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "max_per_channel": {
                "type": "INTEGER",
                "description": (
                    "Recent events to inspect per Windows channel (default 25, max 100)."
                ),
            },
        },
    },
    timeout_seconds=30.0,
)
def soc_live_windows_logs(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Collect real live Windows Event Logs from this laptop and filter with Sigma + Guard."""
    _ = context
    raw_max = arguments.get("max_per_channel")
    try:
        parsed_max = int(raw_max) if raw_max is not None and not isinstance(raw_max, bool) else 25
    except (TypeError, ValueError):
        parsed_max = 25
    max_per_channel = max(1, min(100, parsed_max))
    snapshot = collect_live_windows_events(max_per_channel=max_per_channel)

    pipeline = get_runtime_pipeline()
    alerts = pipeline.detect_events(
        snapshot.events, use_sigma=True, use_behavioral=True, use_killchain=False
    )
    killchain_incidents = pipeline.killchain_correlator.correlate_events(snapshot.events)
    zero_day_count = sum(1 for a in alerts if a.backend == "behavioral_stage2_5")

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    alerts_sorted = sorted(
        alerts,
        key=lambda a: (-severity_rank.get(a.severity, 0), a.alert_id),
    )
    sev_counts = Counter(a.severity for a in alerts_sorted)

    enriched_alerts: list[dict[str, Any]] = []
    injections_caught = 0
    for a in alerts_sorted[:6]:
        guard = inspect_event_for_injection(a.event, enabled=True)
        if guard.injection_detected:
            injections_caught += 1
        tech_id = a.mitre_techniques[0] if a.mitre_techniques else "NONE"
        enriched_alerts.append(
            {
                "alert_id": a.alert_id,
                "severity": a.severity,
                "technique_id": tech_id,
                "rule_title": a.rule_title,
                "rule_title_ar": a.rule_title_ar or a.rule_title,
                "channel": a.event.channel,
                "event_id": a.event.event_id,
                "timestamp": a.event.timestamp,
                "command_snippet": (a.event.command_line or a.event.details)[:180],
                "injection_detected": guard.injection_detected,
            }
        )

    recent_preview = [
        {
            "timestamp": e.timestamp,
            "channel": e.channel,
            "event_id": e.event_id,
            "provider": str(e.raw.get("ProviderName", "")),
        }
        for e in snapshot.events[:5]
    ]

    summary = {
        "data_source": "LIVE_WINDOWS_HOST (سجلات جهازك الحقيقية الحية)",
        "hostname": snapshot.hostname,
        "os_caption": snapshot.os_caption,
        "is_windows_server": snapshot.is_windows_server,
        "channels_scanned": list(snapshot.channels_scanned),
        "channels_skipped": snapshot.channels_skipped,
        "live_events_scanned": len(snapshot.events),
        "alerts_matched": len(alerts_sorted),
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
        "injections_detected": injections_caught,
        "status": (
            "CLEAN - لم يتم رصد أي إنذار أمني مشبوه في أحدث السجلات الحية للجهاز."
            if not alerts_sorted
            else f"ALERTS_FOUND - تم رصد {len(alerts_sorted)} إنذاراً يستدعي المراجعة."
        ),
        "top_alerts": enriched_alerts,
        "recent_events_preview": recent_preview,
    }
    return ToolResult.ok(json.dumps(summary, ensure_ascii=False, indent=2))
