"""Stage 2 tool: Filter Windows/Sysmon logs using Sigma rules (Chainsaw or Python engine)."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.injection_guard import inspect_event_for_injection
from muharraqi.soc.log_loader import (
    load_events_from_file,
    load_events_from_text,
    load_sample_dataset,
)
from muharraqi.soc.runtime import get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_sigma_filter",
    description=(
        "Filter recorded Windows/Sysmon logs (file path, raw JSON/JSONL text, or bundled "
        "Mordor Replay dataset) using Sigma rules. Use this when scanning a log file or "
        "testing the Mordor replay dataset; for THIS PC's live logs use soc_live_windows_logs."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "log_path": {
                "type": "STRING",
                "description": "Optional local path to a .jsonl, .json, or .evtx Windows log file.",
            },
            "raw_logs": {
                "type": "STRING",
                "description": "Optional raw JSON or JSONL Windows/Sysmon event text.",
            },
            "include_injected": {
                "type": "BOOLEAN",
                "description": "Include log-injection cases when scanning bundled Mordor logs.",
            },
            "limit": {
                "type": "INTEGER",
                "description": "Maximum number of top-severity alerts to return (default 6).",
            },
        },
    },
    timeout_seconds=60.0,
)
def soc_sigma_filter(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Run Stage 2 Sigma filtering over logs and return accurate, severity-sorted alert JSON."""
    _ = context
    pipeline = get_runtime_pipeline()
    log_path = str(arguments.get("log_path") or "").strip()
    raw_logs = str(arguments.get("raw_logs") or "").strip()
    include_injected = bool(arguments.get("include_injected", True))
    raw_limit = arguments.get("limit")
    try:
        parsed_limit = (
            int(raw_limit) if raw_limit is not None and not isinstance(raw_limit, bool) else 6
        )
    except (TypeError, ValueError):
        parsed_limit = 6
    limit = max(1, min(100, parsed_limit))

    killchain_incidents = []
    data_source = "MORDOR_REPLAY_DATASET (بيانات هجمات مسجّلة للتجربة Replay - ليست من جهازك الحي)"
    if log_path:
        target = Path(log_path)
        if not target.exists():
            return ToolResult.failure(f"Log file not found: {log_path}")
        data_source = f"LOCAL_FILE ({target})"
        if target.suffix.lower() == ".evtx":
            try:
                alerts = pipeline.sigma_filter.hunt_evtx_with_chainsaw(target)
                total_events = len(alerts)
            except RuntimeError as exc:
                return ToolResult.failure(str(exc))
        else:
            events = load_events_from_file(target)
            total_events = len(events)
            alerts = pipeline.detect_events(
                events, use_sigma=True, use_behavioral=True, use_killchain=False
            )
            killchain_incidents = pipeline.killchain_correlator.correlate_events(events)
    elif raw_logs:
        data_source = "USER_PROVIDED_RAW_LOGS"
        events = load_events_from_text(raw_logs)
        total_events = len(events)
        alerts = pipeline.detect_events(
            events, use_sigma=True, use_behavioral=True, use_killchain=False
        )
        killchain_incidents = pipeline.killchain_correlator.correlate_events(events)
    else:
        events = load_sample_dataset(include_injected=include_injected)
        total_events = len(events)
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

    top_items: list[dict[str, Any]] = []
    for a in sorted_alerts[:limit]:
        guard = inspect_event_for_injection(a.event, enabled=True)
        tech_id = a.mitre_techniques[0] if a.mitre_techniques else "NONE"
        top_items.append(
            {
                "alert_id": a.alert_id,
                "severity": a.severity,
                "technique_id": tech_id,
                "rule_title": a.rule_title,
                "rule_title_ar": a.rule_title_ar or a.rule_title,
                "event_id": a.event.event_id,
                "image": a.event.image or a.event.source_image,
                "command_line": a.event.command_line[:160],
                "injection_detected": guard.injection_detected,
            }
        )

    summary = {
        "data_source": data_source,
        "backend": pipeline.sigma_filter.active_backend,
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
        "reduction_percent": round(
            (1.0 - (len(sorted_alerts) / total_events)) * 100.0, 1
        )
        if total_events
        else 0.0,
        "showing_top_alerts": len(top_items),
        "alerts": top_items,
    }
    return ToolResult.ok(json.dumps(summary, ensure_ascii=False, indent=2))
