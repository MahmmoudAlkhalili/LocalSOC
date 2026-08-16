"""Run (or recite) a learned capability by name.

A ``script``/``skill`` capability executes its compile-checked script in a
subprocess with a hard timeout, and the spoken result is the script's REAL
output - stdout on success, stderr on failure, never a paraphrase. A
``knowledge`` capability recites its steps; it never pretends to run.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import capability_store
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_RUN_TIMEOUT_S = 45
_OUTPUT_CAP = 700


def _run_script(script_path: str, extra: list[str]) -> subprocess.CompletedProcess:
    """Execute the capability script. Injectable seam for tests."""
    return subprocess.run(
        [sys.executable, script_path, *extra],
        capture_output=True,
        text=True,
        timeout=_RUN_TIMEOUT_S,
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "name": {"type": "STRING", "description": "The learned capability to run."},
        "args": {
            "type": "STRING",
            "description": "Optional space-separated arguments for the script.",
        },
    },
    "required": ["name"],
}


@tool(
    name="capability_run",
    description=(
        "Run a LEARNED capability by name (from learn_capability or an "
        "installed skill). Script capabilities actually execute and report "
        "their real output; knowledge capabilities are recited step by step. "
        "Use capability_catalog to see what exists."
    ),
    parameters=_SCHEMA,
    timeout_seconds=60.0,
)
def capability_run(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    name = str(arguments.get("name") or "").strip()
    if not name:
        return ToolResult.failure("Which capability? Give me its name.")
    extra = str(arguments.get("args") or "").split()

    capability = capability_store.find(name)
    if capability is None:
        known = ", ".join(c["slug"] for c in capability_store.load_all()) or "none yet"
        return ToolResult.failure(
            f"I have not learned anything called {name!r}. Learned: {known}."
        )

    script_name = capability.get("script")
    if not script_name:
        steps = capability.get("steps") or []
        if not steps:
            return ToolResult.ok(
                f"{capability['slug']} is knowledge with no recorded steps - "
                "only its description: " + str(capability.get("description", ""))
            )
        numbered = "; ".join(f"{i}. {step}" for i, step in enumerate(steps, start=1))
        return ToolResult.ok(
            f"{capability['slug']} is knowledge, not a script - the steps: {numbered}"
        )

    script_path = capability_store.capabilities_dir() / capability["slug"] / str(script_name)
    if not script_path.is_file():
        return ToolResult.failure(
            f"{capability['slug']} claims a script but the file is missing - "
            "re-learn it or remove it."
        )

    context.log(f"capability_run: executing {capability['slug']}")
    try:
        completed = _run_script(str(script_path), extra)
    except subprocess.TimeoutExpired:
        return ToolResult.failure(
            f"{capability['slug']} ran past {_RUN_TIMEOUT_S} seconds and was stopped."
        )
    except OSError as exc:
        return ToolResult.failure(f"Could not start {capability['slug']}: {exc}")

    stdout = (completed.stdout or "").strip()
    stderr = (completed.stderr or "").strip()
    if completed.returncode != 0:
        detail = stderr[-_OUTPUT_CAP:] or stdout[-_OUTPUT_CAP:] or "no output"
        return ToolResult.failure(
            f"{capability['slug']} failed (exit {completed.returncode}): {detail}"
        )
    return ToolResult.ok(
        f"{capability['slug']} ran fine. Output: {stdout[:_OUTPUT_CAP] or '(none)'}"
    )
