"""The unified failure ledger - nothing that failed is silently lost.

The personality orders the model to record every command it could not fulfil;
this is where those records live, and where 'what failed?' is answered from.
Append-only JSONL under ``data/state/`` so a human can audit it in a text
editor, matching the project's memory-you-can-open-in-Notepad doctrine.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_REPORT_LIMIT = 5
_lock = threading.Lock()


def _ledger_path() -> Path:
    return resolve_paths().state_dir / "failures.jsonl"


def read_entries(path: Path | None = None) -> list[dict[str, Any]]:
    """Every recorded failure, oldest first. Tolerates a corrupt line."""
    location = path or _ledger_path()
    if not location.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in location.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            loaded = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(loaded, dict):
            entries.append(loaded)
    return entries


def record_failure(what: str, why: str) -> None:
    """Append one failure. Used by this tool and, later, by auto-recorders."""
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "what": what,
        "why": why,
    }
    path = _ledger_path()
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as ledger:
            ledger.write(json.dumps(entry, ensure_ascii=False) + "\n")


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'record' a failure, or 'report' the recent ones.",
        },
        "what": {
            "type": "STRING",
            "description": "For record: the command or task that failed, briefly.",
        },
        "why": {
            "type": "STRING",
            "description": "For record: the concrete reason it failed.",
        },
    },
    "required": ["action"],
}


@tool(
    name="failure_report",
    description=(
        "The unified failure ledger. action='record' the moment a user command "
        "cannot be fulfilled (what + why), so it is never silently lost. "
        "action='report' reads back the recent failures - use it when the user "
        "asks 'what failed', 'ماذا فشل', 'شنو ما اشتغل', or why something did "
        "not work. Be honest: never claim something worked when this ledger "
        "says it failed."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def failure_report(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "report").strip().lower()

    if action == "record":
        what = str(arguments.get("what") or "").strip()
        why = str(arguments.get("why") or "").strip()
        if not what:
            return ToolResult.failure("Recording a failure needs 'what' failed.")
        record_failure(what, why or "no reason given")
        # Silent: the user already heard the failure itself; the bookkeeping
        # should not be narrated on top of it.
        return ToolResult.ok("Recorded.", silent=True)

    if action != "report":
        return ToolResult.failure(f"Unknown action {action!r}; use 'record' or 'report'.")

    entries = read_entries()
    if not entries:
        return ToolResult.ok("The failure ledger is empty - nothing recorded has failed.")

    recent = entries[-_REPORT_LIMIT:]
    lines = [f"{entry.get('what', '?')} - {entry.get('why', '?')}" for entry in recent]
    return ToolResult.ok(
        f"{len(entries)} failure(s) recorded. Most recent {len(recent)}: "
        + "; ".join(lines)
        + "."
    )
