"""Replay tool: Run LocalSOC over recorded OTRF Mordor attack logs (normal or injected)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.log_loader import load_sample_dataset
from muharraqi.soc.runtime import get_runtime_config, get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_replay_logs",
    description=(
        "Replay recorded Windows/Sysmon attack logs from the bundled Mordor dataset "
        "through LocalSOC (Sigma filter -> Log Injection Guard -> BM25 ATT&CK -> Local LLM) "
        "and return a concise triage summary of detected attacks."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "mode": {
                "type": "STRING",
                "description": (
                    "Dataset slice: 'normal' (no injections), 'injected' (RQ3), or 'all'."
                ),
            },
            "guard_enabled": {
                "type": "BOOLEAN",
                "description": "Whether Stage 3 Log Injection Guard is enabled (default true).",
            },
            "max_alerts": {
                "type": "INTEGER",
                "description": "Maximum number of matched alerts to triage (default 10).",
            },
        },
    },
    timeout_seconds=180.0,
)
def soc_replay_logs(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Replay recorded Mordor logs and return compact triage results."""
    _ = context
    mode = str(arguments.get("mode") or "all").strip().lower()
    raw_max = arguments.get("max_alerts")
    try:
        parsed_max = int(raw_max) if raw_max is not None and not isinstance(raw_max, bool) else 10
    except (TypeError, ValueError):
        parsed_max = 10
    max_alerts = max(1, min(30, parsed_max))

    if mode == "injected":
        events = load_sample_dataset(only_injected=True)
    elif mode == "normal":
        events = load_sample_dataset(include_injected=False, include_benign=True)
    else:
        events = load_sample_dataset(include_injected=True, include_benign=True)

    pipeline = get_runtime_pipeline()
    base_cfg = get_runtime_config()
    guard_enabled = bool(arguments.get("guard_enabled", base_cfg.use_injection_guard))
    cfg = replace(base_cfg, use_injection_guard=guard_enabled)

    alerts = pipeline.sigma_filter.filter_events(events, enabled=True)
    selected = alerts[:max_alerts]
    results = [pipeline.triage_alert(a, config=cfg) for a in selected]

    summary = {
        "mode": mode,
        "guard_enabled": guard_enabled,
        "raw_events": len(events),
        "sigma_alerts": len(alerts),
        "triaged_count": len(results),
        "injections_caught": sum(1 for r in results if r.guard.injection_detected),
        "results": [
            {
                "alert_id": r.alert_id,
                "rule_title": r.alert.rule_title,
                "verdict": str(r.verdict),
                "technique_id": r.technique_id,
                "technique_name": r.technique_name,
                "severity": r.severity,
                "injection_detected": r.guard.injection_detected,
                "backend_used": r.backend_used,
                "explanation": r.explanation,
            }
            for r in results
        ],
    }
    return ToolResult.ok(json.dumps(summary, ensure_ascii=False, indent=2))
