"""Authenticated dashboard adapter; never registered as a model tool."""

from __future__ import annotations

from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.android_control.tool import android_control
from muharraqi.tools.android_task.actions import Blocked
from muharraqi.tools.android_task.runner import manager
from muharraqi.tools.context import ToolContext


def board_action(params: dict[str, Any], context: ToolContext) -> dict[str, Any]:
    action = params.get("action", "status")
    if action == "start":
        return manager.start(
            params.get("task", ""), params.get("serial", ""), params.get("max_steps", 20), context
        )
    if action == "status":
        return manager.status(str(params.get("job_id") or ""), trusted=True)
    if action == "stop":
        return manager.stop_job(str(params.get("job_id") or ""))
    if action == "approve":
        return manager.approve(str(params.get("job_id") or ""), str(params.get("token") or ""))
    if action in {"apps", "devices"}:
        result = android_control(
            {
                "action": "list_apps" if action == "apps" else "status",
                "serial": params.get("serial", ""),
            },
            context,
        )
        if isinstance(result, str):
            result = ToolResult.ok(result)
        if result.failed:
            raise Blocked(result.text)
        return {"result": result.text}
    raise ValueError("إجراء هاتف غير معروف.")
