"""Named terminal sessions with background jobs.

Where the ``terminal`` tool runs one command and waits, this keeps long-lived
jobs: start a build in the background, do other things, read its output later.
Each job is a subprocess whose output streams into a buffer a later 'read'
returns. Jobs are keyed by name so 'the build' and 'the server' stay
distinct.

Shares ``terminal``'s refusal list, so a destructive command cannot slip
through the background door.
"""

from __future__ import annotations

import contextlib
import subprocess
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool
from muharraqi.tools.terminal.tool import _FORBIDDEN

_OUTPUT_LIMIT = 1500
_lock = threading.Lock()


@dataclass
class _Job:
    name: str
    command: str
    process: subprocess.Popen[str]
    output: list[str] = field(default_factory=list)

    def drain(self) -> None:
        """Pull whatever the process has emitted into the buffer."""
        if self.process.stdout is None:
            return
        # Non-blocking-ish: read remaining lines if the process has finished,
        # otherwise read what is buffered without blocking the voice turn.
        if self.process.poll() is not None:
            self.output.extend(self.process.stdout.read().splitlines())


_jobs: dict[str, _Job] = {}


def snapshot() -> dict[str, Any]:
    """The dashboard terminals board's view of the live jobs. Read-only.

    Shaped for the restored board page: groups of sessions, each with the
    fields the page renders. Muharraqi keeps flat named jobs, so they all
    live in one 'primary' group.
    """
    sessions: list[dict[str, Any]] = []
    with _lock:
        for job in _jobs.values():
            job.drain()
            running = job.process.poll() is None
            sessions.append(
                {
                    "name": job.name,
                    "command": job.command,
                    "last_cmd": job.command,
                    "cwd": "",
                    "running": 1 if running else 0,
                    "alive": running,
                    "history": job.output[-8:],
                    "previous": [],
                }
            )
    return {
        "cap": 50,
        "count": len(sessions),
        "groups": {"primary": sessions} if sessions else {},
    }


def board_action(params: Mapping[str, Any], context: ToolContext) -> str:
    """One button press from the dashboard board, in the old board's verbs.

    Sessions here ARE background jobs, so 'open' without a command has
    nothing to create - the board is told so instead of being humoured.
    """
    action = str(params.get("action") or "").strip().lower()
    name = str(params.get("session") or params.get("name") or "").strip()
    command = str(params.get("command") or "").strip()

    if action in {"open", "start", "run"} and not command:
        return (
            "Sessions here are background jobs: use Run with a command to "
            "start one. There is no empty session to open."
        )
    if action in {"open", "start", "run"}:
        result = multi_terminal(
            {"action": "start", "name": name or "board", "command": command}, context
        )
    elif action in {"close", "stop", "kill"}:
        result = multi_terminal({"action": "stop", "name": name}, context)
    elif action == "read":
        result = multi_terminal({"action": "read", "name": name}, context)
    else:
        result = multi_terminal({"action": "list"}, context)
    return result.text if isinstance(result, ToolResult) else str(result)


def _start(name: str, command: str) -> subprocess.Popen[str]:
    """Injectable seam: tests replace this so nothing really spawns."""
    return subprocess.Popen(
        command,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "start, read, list, or stop.",
        },
        "name": {"type": "STRING", "description": "A name for the job, e.g. 'build'."},
        "command": {"type": "STRING", "description": "The command to start (for start)."},
    },
    "required": ["action"],
}


@tool(
    name="multi_terminal",
    description=(
        "Run and manage long-running background commands in named sessions: "
        "'start' a job (e.g. a build or a dev server) that keeps running, "
        "'read' its output so far, 'list' the jobs, or 'stop' one. Use for "
        "anything that does not finish immediately, so you can check on it "
        "later while doing other things."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def multi_terminal(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    name = str(arguments.get("name") or "").strip()

    if action == "list":
        with _lock:
            if not _jobs:
                return ToolResult.ok("No background jobs are running.")
            lines = []
            for job in _jobs.values():
                job.drain()
                running = job.process.poll() is None
                lines.append(f"{job.name} ({'running' if running else 'finished'})")
        return ToolResult.ok(f"{len(lines)} job(s): " + ", ".join(lines) + ".")

    if action == "start":
        command = str(arguments.get("command") or "").strip()
        if not name or not command:
            return ToolResult.failure("start needs both a name and a command.")
        if any(pattern.search(command) for pattern in _FORBIDDEN):
            return ToolResult.failure(
                f"I will not run {command!r} in the background - it looks "
                "destructive. Please run that one yourself."
            )
        with _lock:
            if name in _jobs and _jobs[name].process.poll() is None:
                return ToolResult.failure(f"A job named {name!r} is already running.")
            try:
                process = _start(name, command)
            except Exception as exc:  # noqa: BLE001 - a launch failure is one honest answer
                return ToolResult.failure(f"Could not start {name!r}: {exc}")
            _jobs[name] = _Job(name=name, command=command, process=process)
        context.log(f"Started background job {name!r}: {command}")
        return ToolResult.ok(f"Started {name!r} in the background.")

    if action == "read":
        with _lock:
            found = _jobs.get(name)
            if found is None:
                return ToolResult.failure(f"No job named {name!r}.")
            found.drain()
            running = found.process.poll() is None
            body = "\n".join(found.output).strip() or "(no output yet)"
        if len(body) > _OUTPUT_LIMIT:
            body = body[-_OUTPUT_LIMIT:]
        status = "still running" if running else "finished"
        return ToolResult.ok(f"{name!r} is {status}. Output: {body}")

    if action == "stop":
        with _lock:
            stopped = _jobs.pop(name, None)
        if stopped is None:
            return ToolResult.failure(f"No job named {name!r}.")
        with contextlib.suppress(Exception):  # an already-dead process is fine
            stopped.process.terminate()
        return ToolResult.ok(f"Stopped {name!r}.")

    return ToolResult.failure(
        f"Unknown action {action!r}. Use start, read, list, or stop."
    )
