"""Stage 5 tool: Run end-to-end LocalSOC triage on a Windows/Sysmon alert or command line."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.log_loader import normalize_event
from muharraqi.soc.models import SigmaAlert, WindowsLogEvent
from muharraqi.soc.runtime import get_runtime_config, get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_triage_alert",
    description=(
        "Run the full offline LocalSOC triage pipeline (Stage 2 Sigma Filter -> Stage 3 "
        "Log Injection Guard -> Stage 4 BM25 Top-5 MITRE ATT&CK Retrieval -> Stage 5 "
        "Local SLM analysis) on a Windows/Sysmon JSON event or a suspicious command line. "
        "Returns structured verdict, MITRE ATT&CK technique ID, explanation, and response steps."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "event_json": {
                "type": "STRING",
                "description": "JSON string of a Windows/Sysmon event, or a raw command line.",
            },
            "image": {
                "type": "STRING",
                "description": "Optional process image path if passing a raw command line.",
            },
            "event_id": {
                "type": "INTEGER",
                "description": "Optional Windows/Sysmon Event ID (default 1).",
            },
            "guard_enabled": {
                "type": "BOOLEAN",
                "description": (
                    "Enable Stage 3 Log Injection Guard (default true; false for RQ3 demo)."
                ),
            },
        },
        "required": ["event_json"],
    },
    timeout_seconds=120.0,
)
def soc_triage_alert(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Triage one Windows/Sysmon event through LocalSOC stages 2-5."""
    _ = context
    raw_input = str(arguments.get("event_json") or "").strip()
    if not raw_input:
        return ToolResult.failure("Please provide 'event_json' (JSON event or command line).")

    event: WindowsLogEvent
    if raw_input.startswith("{"):
        try:
            parsed = json.loads(raw_input)
            if isinstance(parsed, Mapping):
                event = normalize_event(parsed)
            else:
                return ToolResult.failure("event_json must be a JSON object or command string.")
        except json.JSONDecodeError as exc:
            return ToolResult.failure(f"Invalid JSON in event_json: {exc}")
    else:
        raw_eid = arguments.get("event_id")
        try:
            event_id = int(raw_eid) if raw_eid is not None and not isinstance(raw_eid, bool) else 1
        except (TypeError, ValueError):
            event_id = 1
        image = str(arguments.get("image") or raw_input.split()[0])
        event = WindowsLogEvent(
            event_id=event_id,
            timestamp="live-input",
            image=image,
            command_line=raw_input,
        )

    pipeline = get_runtime_pipeline()
    base_cfg = get_runtime_config()
    guard_enabled = bool(arguments.get("guard_enabled", base_cfg.use_injection_guard))
    cfg = replace(base_cfg, use_injection_guard=guard_enabled)

    alerts = pipeline.sigma_filter.filter_events([event], enabled=True)
    alert = (
        alerts[0]
        if alerts
        else SigmaAlert(
            alert_id="LIVE-0001",
            rule_id="raw_bypass",
            rule_title=f"Direct Analyst Event (EventID {event.event_id})",
            severity="medium",
            backend="raw_bypass",
            event=event,
            rule_description="Submitted directly for triage (no Sigma rule matched).",
        )
    )
    result = pipeline.triage_alert(alert, config=cfg)
    return ToolResult.ok(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
