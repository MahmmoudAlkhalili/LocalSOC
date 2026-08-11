"""Run a shell command - the front door to every CLI on the machine.

This is the highest-leverage and highest-risk tool: it drives git, pip, the
`code` CLI, anything. So the safety layer is the real work, not the
subprocess call:

* Plainly destructive commands (format, del /s, rmdir /s, rm -rf, diskpart,
  a bare shutdown) are REFUSED with a spoken reason - a voice assistant
  cannot show a confirmation dialog, so it declines and tells the user to run
  those by hand.
* Every command, allowed or refused, is surfaced to the presenter and so
  reaches the journal - nothing the assistant runs is invisible.
* A timeout bounds a hung command; output is truncated so one chatty command
  cannot flood a spoken reply.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_OUTPUT_LIMIT = 1500
_DEFAULT_TIMEOUT = 45

#: Patterns that are refused outright. Deliberately conservative: better to
#: decline a safe command occasionally than to wipe a disk once.
_FORBIDDEN = (
    re.compile(r"\bformat\b\s+[a-z]:", re.I),
    re.compile(r"\bdel\b.*\s/[sq]", re.I),
    re.compile(r"\brmdir\b.*\s/s", re.I),
    re.compile(r"\brd\b.*\s/s", re.I),
    re.compile(r"\brm\b\s+-\w*[rf]", re.I),
    re.compile(r"\bdiskpart\b", re.I),
    re.compile(r"\b(shutdown|restart-computer)\b", re.I),
    re.compile(r"\bmkfs\b", re.I),
    re.compile(r":\(\)\s*\{", re.I),  # fork bomb
)


def _run(command: str, timeout: int) -> subprocess.CompletedProcess[str]:
    """Injectable seam: tests replace this so nothing really executes."""
    return subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=timeout,
        errors="replace",
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "command": {
            "type": "STRING",
            "description": "The shell command to run, e.g. 'git status' or 'code myproject'.",
        },
    },
    "required": ["command"],
}


@tool(
    name="terminal",
    description=(
        "Run a shell command on this Windows machine: git, pip, npm, the 'code' "
        "CLI to drive VS Code (open folders/files), and any command-line tool. "
        "Use for developer tasks and launching CLIs. Clearly destructive "
        "commands (formatting a disk, recursive deletes, shutdown) are refused "
        "for safety - tell the user to run those themselves."
    ),
    parameters=_SCHEMA,
    timeout_seconds=float(_DEFAULT_TIMEOUT + 10),
)
def terminal(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    command = str(arguments.get("command") or "").strip()
    if not command:
        return ToolResult.failure("No command was given.")

    if any(pattern.search(command) for pattern in _FORBIDDEN):
        return ToolResult.failure(
            f"I will not run {command!r} - it looks destructive (disk format, "
            "recursive delete, or shutdown). Please run that one yourself."
        )

    context.log(f"Running: {command}")
    try:
        completed = _run(command, _DEFAULT_TIMEOUT)
    except subprocess.TimeoutExpired:
        return ToolResult.failure(
            f"The command did not finish within {_DEFAULT_TIMEOUT} seconds, so "
            "I stopped waiting for it."
        )
    except Exception as exc:  # noqa: BLE001 - a launch failure is one honest answer
        return ToolResult.failure(f"The command could not be started: {exc}")

    output = (completed.stdout or "").strip()
    errors = (completed.stderr or "").strip()
    body = output or errors or "(no output)"
    if len(body) > _OUTPUT_LIMIT:
        body = body[:_OUTPUT_LIMIT] + " ...(truncated)"

    if completed.returncode != 0:
        return ToolResult.failure(
            f"Exit code {completed.returncode}. {body}"
        )
    return ToolResult.ok(body)
