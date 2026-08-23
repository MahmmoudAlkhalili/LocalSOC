"""Develop the assistant's own code from a spoken goal - by hiring Claude Code.

The owner's instruction, verbatim in spirit: when asked to develop anything
in himself, the assistant opens a terminal, goes to the project folder, runs
Claude Code, and asks IT to do the development. This tool is that, and no
more: it turns the spoken goal into a written brief, delegates through
:mod:`muharraqi.tools.claude_code`, and returns at once - the result is
spoken later when Claude finishes, and a restart follows automatically so
the new code is live (unless the owner said not to).

Why not generate the code here, as the first version did: a flash-tier model
producing a whole file against a strictly typed, fully tested codebase mostly
failed the gate. Claude Code reads the tree, runs the tests, and fixes what
it breaks - the standard the project is held to anyway.

Two shapes of work:

* ``new_tool`` - a name and a goal: a complete tool slice under
  ``tools/<name>/`` with tests;
* ``improve`` - an existing file and a goal.

No mode at all is fine: the goal alone is the brief.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import claude_code, selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "goal": {
            "type": "STRING",
            "description": "What the change should achieve, concretely, in the user's words.",
        },
        "mode": {
            "type": "STRING",
            "description": (
                "'new_tool' to build a new tool (give name), 'improve' to change "
                "an existing file (give path), 'status' to hear how running jobs "
                "are doing. Omit for a general development task."
            ),
        },
        "name": {"type": "STRING", "description": "For new_tool: the snake_case tool name."},
        "path": {
            "type": "STRING",
            "description": "For improve: the source file, relative to the project root.",
        },
        "restart": {
            "type": "STRING",
            "description": "'no' to skip the automatic restart after Claude finishes.",
        },
        "force": {
            "type": "STRING",
            "description": (
                "For new_tool: 'yes' to build even though a similarly named tool "
                "exists - only after the user confirmed they want it anyway."
            ),
        },
    },
}


def _wants_restart(arguments: Mapping[str, Any]) -> bool:
    return str(arguments.get("restart") or "yes").strip().lower() not in ("no", "false", "0")


def _known_tools() -> set[str]:
    """Every tool name that exists: live in the registry, or on disk waiting
    for a restart. Injectable seam for tests."""
    from muharraqi.tools.registry import default_registry

    names = set(default_registry.names())
    tools_dir = selfcode.project_root() / "src" / "muharraqi" / "tools"
    if tools_dir.is_dir():
        names.update(
            folder.name for folder in tools_dir.iterdir()
            if folder.is_dir() and (folder / "tool.py").is_file()
        )
    return names


def _squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _existing_match(name: str) -> tuple[str | None, list[str]]:
    """(exact match, similar names) for a requested tool name.

    'dice_roll' vs 'diceroll' / 'dice-roll' is exact; 'roll_dice' vs
    'dice_roll' is similar (they share a word). The registry refuses
    duplicate names outright, and a near-duplicate is almost always the
    user forgetting what he already has - so both are reported BEFORE any
    work starts.
    """
    known = _known_tools()
    wanted = _squash(name)
    for existing in known:
        if _squash(existing) == wanted:
            return existing, []
    words = {w for w in name.lower().split("_") if len(w) > 2}
    similar = sorted(
        existing for existing in known
        if words & {w for w in existing.lower().split("_") if len(w) > 2}
    )
    return None, similar


@tool(
    name="self_develop",
    description=(
        "Develop your own code by delegating to Claude Code: a terminal opens "
        "at the project and Claude builds it (new tool, improvement, or any "
        "development goal), runs the tests, and reports back. For a new tool "
        "it FIRST checks whether that tool already exists and tells the user "
        "either way - an existing or similar tool means nothing is built unless "
        "the user insists (force='yes'). You return at once; the outcome is "
        "spoken when Claude finishes, then you restart automatically to apply "
        "it (restart='no' to skip). mode='status' for running jobs. Use for "
        "'develop/build/add ... to yourself'."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def self_develop(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    mode = str(arguments.get("mode") or "").strip().lower()
    goal = str(arguments.get("goal") or "").strip()
    restart = _wants_restart(arguments)

    if mode == "status":
        return ToolResult.ok(claude_code.describe_jobs())
    if not goal:
        return ToolResult.failure("What is the goal? I need to know what to build.")

    if mode == "new_tool":
        name = re.sub(r"[^a-z0-9_]", "_", str(arguments.get("name") or "").strip().lower())
        name = name.strip("_")
        if not name:
            return ToolResult.failure("What should the new tool be called? I need a name.")
        exact, similar = _existing_match(name)
        if exact:
            return ToolResult.ok(
                f"A tool called {exact} already exists - nothing to build. Say "
                f"'how does {exact} work?' to hear what it does, or give the new "
                "tool a different name if it is really something else."
            )
        force = str(arguments.get("force") or "").strip().lower() in ("yes", "true")
        if similar and not force:
            return ToolResult.ok(
                f"No tool called {name} exists, but this looks close to what you "
                f"already have: {', '.join(similar)}. I have not started anything. "
                "If you want it built anyway, say so and I will go ahead."
            )
        what = f"the new {name} tool"
        task = (
            f"Build a NEW tool slice named '{name}' at src/muharraqi/tools/{name}/ "
            f"(with __init__.py and tool.py) that does this: {goal}\n"
            "Give it a clear description the voice model can choose it by, an "
            "honest failure path, and tests in a new or existing tests/ file. "
            "Run the gate before finishing."
        )
    elif mode == "improve":
        spoken = str(arguments.get("path") or "").strip()
        if not spoken:
            return ToolResult.failure("Which file should I improve? I need its path.")
        try:
            target = selfcode.guarded_path(spoken, must_exist=True)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(str(exc))
        relative = target.relative_to(selfcode.project_root()).as_posix()
        what = f"the improvement to {target.name}"
        task = (
            f"Improve the file {relative} so that: {goal}\n"
            "Keep everything unrelated to the goal exactly as it is, update or "
            "add tests for the change, and run the gate before finishing."
        )
    else:
        what = "the development task"
        task = (
            f"Carry out this development task in the project: {goal}\n"
            "Run the gate before finishing."
        )

    def on_done(outcome: claude_code.Outcome) -> None:
        claude_code.finish(context.alert, outcome, what=what, restart=restart)

    try:
        job = claude_code.start_job("develop", what, task, on_done)
    except RuntimeError as exc:
        return ToolResult.failure(str(exc))
    context.log(f"self_develop: delegated {what} to Claude Code (job {job.id})")
    tail = " and restart to apply it" if restart else ""
    lead = f"No tool called {name} exists yet, so I am building it. " if mode == "new_tool" else ""
    return ToolResult.ok(
        f"{lead}Claude Code is on it - a terminal window just opened at the project and "
        f"it is building {what}. I will tell you when it finishes{tail}."
    )
