"""Relaunch the assistant to apply code changes - without ever bricking it.

Two guarantees around a fundamentally rough operation:

* **The spine guard.** Before anything else, every source file in the tree is
  parse-checked. If a self-edit (or a human) left the code unparseable, the
  restart is REFUSED with the broken files named - a dead process that can
  never come back is the one failure this stack must not allow.
* **The restart marker.** A note is written before going down; the prompt
  pipeline injects it on the next boot, so the assistant wakes KNOWING it
  just restarted successfully instead of asking to restart again.

The relaunch itself: a detached helper process waits a moment (letting this
process release the microphone and the dashboard port), then starts the same
command line again; meanwhile this process exits shortly after the spoken
confirmation goes out.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_EXIT_DELAY_S = 2.0
_RELAUNCH_DELAY_S = 4.0


def marker_path() -> Path:
    return resolve_paths().state_dir / "restart_marker.json"


def _write_marker(reason: str) -> None:
    path = marker_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {"ts": datetime.now().isoformat(timespec="seconds"), "reason": reason},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def _spawn_relauncher() -> None:
    """Start a detached helper that relaunches this command line after a
    pause. Injectable seam - tests must never actually respawn anything.

    The relaunched assistant gets its OWN VISIBLE console window on Windows.
    The first version started it fully detached - it came back alive but
    invisible, holding the microphone and the dashboard port, and the owner
    started a second copy into a port conflict. A restart the owner cannot
    see is indistinguishable from a crash.
    """
    arguments = json.dumps(sys.argv[1:])
    helper_flags = 0
    child_flags = 0
    if sys.platform == "win32":
        helper_flags = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(
            subprocess, "DETACHED_PROCESS", 0
        )
        child_flags = subprocess.CREATE_NEW_CONSOLE
    bootstrap = (
        f"import json,subprocess,sys,time; time.sleep({_RELAUNCH_DELAY_S}); "
        "subprocess.Popen([sys.executable,'-c',"
        "\"import sys,json; sys.argv=['muharraqi']+json.loads(sys.argv[1]); "
        f'from muharraqi.app.cli import main; main()", {arguments!r}], '
        f"creationflags={child_flags})"
    )
    subprocess.Popen(
        [sys.executable, "-c", bootstrap],
        creationflags=helper_flags,
        close_fds=True,
    )


def _schedule_exit() -> None:
    """Leave after the confirmation has gone out. Injectable seam for tests."""
    timer = threading.Timer(_EXIT_DELAY_S, os._exit, args=(0,))
    timer.daemon = True
    timer.start()


def relaunch(reason: str) -> str | None:
    """Spine-check, write the marker, spawn the relauncher, schedule exit.

    Returns one speakable sentence when the restart is refused or cannot be
    arranged, ``None`` when it is on its way. Shared by the tool body and by
    the Claude Code completion handler, so there is exactly one restart path.
    """
    broken = selfcode.spine_check()
    if broken:
        return (
            "REFUSED: the source tree does not parse, restarting would brick me. "
            "Broken: " + "; ".join(broken[:5]) + ". Fix or rollback first."
        )
    try:
        _write_marker(reason)
        _spawn_relauncher()
    except Exception as exc:  # noqa: BLE001 - a failed relaunch must be spoken
        return f"Could not arrange the relaunch: {exc}"
    _schedule_exit()
    return None


def _pending_restart_slices() -> list[str]:
    """Tool folders on disk that are not in the live registry - work waiting
    for a restart to activate (self_develop / self_expand output)."""
    from muharraqi.tools.registry import default_registry

    tools_dir = selfcode.project_root() / "src" / "muharraqi" / "tools"
    if not tools_dir.is_dir():
        return []
    pending: list[str] = []
    for folder in tools_dir.iterdir():
        if folder.is_dir() and (folder / "tool.py").is_file() and folder.name not in (
            default_registry
        ):
            pending.append(folder.name)
    return sorted(pending)


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'restart' to relaunch now, 'status' for spine + pending changes.",
        },
        "reason": {
            "type": "STRING",
            "description": "For restart: why (e.g. 'apply the new ext_calculator tool').",
        },
    },
    "required": ["action"],
}


@tool(
    name="restart_self",
    description=(
        "Relaunch yourself to apply code changes (new tools from self_develop/"
        "self_expand, edits to loaded modules). The spine guard refuses to "
        "restart if any source file is unparseable, so you can never brick "
        "yourself. action='status' reports the spine and which new tools are "
        "waiting for a restart. Never restart without the user asking or "
        "agreeing to it."
    ),
    parameters=_SCHEMA,
    timeout_seconds=60.0,
)
def restart_self(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()

    if action == "status":
        broken = selfcode.spine_check()
        pending = _pending_restart_slices()
        if broken:
            return ToolResult.ok(
                "The spine is BROKEN - restarting now would kill me: "
                + "; ".join(broken[:5])
                + ". Fix or rollback first (self_edit action='rollback')."
            )
        note = "The spine is intact - a restart is safe."
        if pending:
            note += (
                f" Waiting for restart to activate: {', '.join(pending)}."
            )
        else:
            note += " Nothing is waiting on a restart."
        return ToolResult.ok(note)

    if action == "restart":
        reason = str(arguments.get("reason") or "").strip() or "apply code changes"
        error = relaunch(reason)
        if error:
            return ToolResult.failure(error)
        return ToolResult.ok(
            "Restarting now to " + reason + ". Back in a few seconds, sir."
        )

    return ToolResult.failure(f"Unknown action {action!r}. Use 'restart' or 'status'.")
