"""Model entry point: approval is deliberately NOT a model-callable action."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.android_control.tool import android_control
from muharraqi.tools.android_task.actions import Blocked
from muharraqi.tools.android_task.runner import manager
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="android_task",
    description=(
        "Screen-aware Android/social-media task: start a bounded background observe-act-verify "
        "workflow on the real phone (native apps or browser). Returns a job id, NOT completion. "
        "Use status to inspect the result, stop to cancel. Sensitive actions pause for the "
        "user's confirmation on the Phone dashboard. Never approve via another tool. "
        "Uses the existing Gemini vision service for current screen images. This is the ONLY "
        "phone input route, even for a single Share/Skip/Back tap. Speak the announcement field; "
        "only completed with verified=true and verification evidence is success."
    ),
    parameters={
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["start", "status", "stop", "apps"]},
            "task": {"type": "string", "description": "Complete user-authorized phone task."},
            "serial": {"type": "string"},
            "job_id": {"type": "string"},
            "max_steps": {"type": "integer", "minimum": 1, "maximum": 40},
        },
        "required": ["action"],
    },
)
def android_task(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    try:
        action = arguments.get("action")
        if action == "start":
            result = manager.start(
                arguments.get("task", ""),
                arguments.get("serial", ""),
                arguments.get("max_steps", 20),
                context,
            )
        elif action == "status":
            result = manager.status(str(arguments.get("job_id") or ""))
        elif action == "stop":
            result = manager.stop_job(str(arguments.get("job_id") or ""))
        elif action == "apps":
            outcome = android_control(
                {"action": "list_apps", "serial": arguments.get("serial", "")}, context
            )
            return outcome if isinstance(outcome, ToolResult) else ToolResult.ok(outcome)
        else:
            return ToolResult.failure("Use start, status, stop, or apps. Approval is user-only.")
        return ToolResult.ok(json.dumps(result, ensure_ascii=False))
    except (ValueError, Blocked) as exc:
        return ToolResult.failure(str(exc))
