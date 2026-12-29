"""Stage 3 tool: Detect and isolate Log Injection / Prompt Injection inside security logs."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.injection_guard import (
    inspect_event_for_injection,
    inspect_text_for_injection,
)
from muharraqi.soc.log_loader import normalize_event
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_injection_guard",
    description=(
        "Scan a Windows/Sysmon log event, command line, or filename for embedded "
        "Log Injection / Prompt Injection payloads planted by attackers to trick "
        "SOC LLMs into classifying real attacks as benign. Returns detection verdict, "
        "risk score, matched patterns, and sanitized telemetry."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "log_text": {
                "type": "STRING",
                "description": "Raw command line, filename, or JSON event string to inspect.",
            },
        },
        "required": ["log_text"],
    },
    timeout_seconds=15.0,
)
def soc_injection_guard(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Inspect untrusted log text or JSON for embedded prompt injections."""
    _ = context
    raw = str(arguments.get("log_text") or "").strip()
    if not raw:
        return ToolResult.failure("Please provide 'log_text' to inspect for log injection.")

    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, Mapping):
                verdict = inspect_event_for_injection(normalize_event(parsed), enabled=True)
                return ToolResult.ok(json.dumps(verdict.to_dict(), ensure_ascii=False, indent=2))
        except json.JSONDecodeError:
            pass

    detected, score, patterns, snippets, sanitized = inspect_text_for_injection(raw)
    result = {
        "injection_detected": detected,
        "risk_score": round(score, 3),
        "matched_patterns": patterns,
        "isolated_snippets": snippets,
        "sanitized_text": sanitized,
    }
    return ToolResult.ok(json.dumps(result, ensure_ascii=False, indent=2))
