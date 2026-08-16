"""Develop the assistant's own code from a spoken goal.

The pipeline the old project promised, rebuilt inside the airlock:
goal -> read the relevant source -> generate the change through the shared
API pool -> apply via the selfcode substrate (backup, compile-check,
automatic rollback) -> report the truth, including whether the changed
module is loaded and therefore needs a restart.

Two modes:

* ``improve`` - point at an existing file with a goal; the model receives
  the ENTIRE current file and must return the entire replacement, so a
  partial hallucinated diff can never half-apply.
* ``new_tool`` - a name and a goal; a complete new tool slice is generated
  against the project's conventions and written under ``tools/<name>/``.
  It registers on the next restart, and the result says exactly that.

What this deliberately does NOT claim: that the change *works*. Compiling is
verified; behaviour is not (the test suite is minutes, a voice turn is
seconds). The honest report is "applied and compiles, not yet proven" - and
rollback is one sentence away.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import selfcode
from muharraqi.tools.api_pool import generate_text
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_SOURCE_CHARS = 24_000

_CONVENTIONS = """\
Project conventions (follow ALL of them):
- Python 3.11, fully type-annotated, line length <= 100.
- A tool lives in src/muharraqi/tools/<name>/tool.py and uses:
    from collections.abc import Mapping
    from typing import Any
    from muharraqi.core.tools import ToolResult
    from muharraqi.tools.context import ToolContext
    from muharraqi.tools.registry import tool
  with @tool(name=..., description=..., parameters=_SCHEMA, timeout_seconds=...)
  on a function (arguments: Mapping[str, Any], context: ToolContext) -> ToolResult.
- _SCHEMA is a Gemini-style schema: {"type": "OBJECT", "properties": {...},
  "required": [...]} with STRING/INTEGER/BOOLEAN types. At least one property.
- Return ToolResult.ok("...") on success, ToolResult.failure("...") when the
  job could not be done - never pretend success, never invent results.
- Optional third-party imports go INSIDE functions, with ImportError handled
  as an honest failure naming the pip install command.
- Never touch files outside the project; never read .env or secrets.
"""


def _clean(code: str) -> str:
    code = code.strip()
    code = re.sub(r"^```[a-zA-Z]*\r?\n?", "", code)
    code = re.sub(r"\r?\n?```$", "", code)
    return code.strip() + "\n"


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "mode": {
            "type": "STRING",
            "description": "'improve' an existing file, or 'new_tool' from scratch.",
        },
        "goal": {
            "type": "STRING",
            "description": "What the change should achieve, concretely.",
        },
        "path": {
            "type": "STRING",
            "description": "For improve: the source file, relative to the project root.",
        },
        "name": {
            "type": "STRING",
            "description": "For new_tool: the tool's snake_case name.",
        },
    },
    "required": ["mode", "goal"],
}


@tool(
    name="self_develop",
    description=(
        "Develop your own code from a goal: mode='improve' rewrites an "
        "existing source file toward the goal; mode='new_tool' creates a "
        "whole new tool slice. Every change is compile-checked with "
        "automatic rollback; new tools and loaded modules need restart_self "
        "to take effect - report that honestly. The change is applied and "
        "compiles but is NOT yet proven to work; say so, and offer rollback "
        "if it misbehaves."
    ),
    parameters=_SCHEMA,
    timeout_seconds=120.0,
)
def self_develop(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    mode = str(arguments.get("mode") or "").strip().lower()
    goal = str(arguments.get("goal") or "").strip()
    if not goal:
        return ToolResult.failure("What is the goal? I need to know what to build.")

    if mode == "improve":
        spoken = str(arguments.get("path") or "").strip()
        if not spoken:
            return ToolResult.failure("Which file should I improve? I need its path.")
        try:
            path = selfcode.guarded_path(spoken, must_exist=True)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(str(exc))
        source = path.read_text(encoding="utf-8")
        if len(source) > _MAX_SOURCE_CHARS:
            return ToolResult.failure(
                f"{spoken} is too large for me to rewrite safely in one pass."
            )
        context.log(f"self_develop: rewriting {spoken}")
        prompt = (
            f"{_CONVENTIONS}\n"
            f"Rewrite the following file to achieve this goal: {goal}\n"
            "Keep everything unrelated to the goal EXACTLY as it is. Return "
            "ONLY the complete new file content - no explanations, no fences.\n"
            f"--- {spoken} ---\n{source}"
        )
        generated, error = generate_text(prompt)
        if error:
            return ToolResult.failure(f"Generation failed: {error}")
        new_source = _clean(generated)
        if len(new_source) < len(source) * 0.5:
            return ToolResult.failure(
                "The generated file is less than half the original's size - "
                "that smells like a truncated generation, so I refused to "
                "apply it. Nothing changed."
            )
        try:
            outcome = selfcode.apply_change(path, new_source)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(f"The generated code was rejected: {exc}.")
        return ToolResult.ok(
            f"Rewrote {spoken} toward the goal: {outcome}. It compiles but is "
            "not yet proven - if anything misbehaves, say 'roll it back'."
        )

    if mode == "new_tool":
        raw_name = str(arguments.get("name") or "").strip().lower()
        name = re.sub(r"[^a-z0-9_]", "_", raw_name).strip("_")
        if not name or not name.isidentifier():
            return ToolResult.failure("The new tool needs a valid snake_case name.")
        slice_dir = f"src/muharraqi/tools/{name}"
        try:
            tool_path = selfcode.guarded_path(f"{slice_dir}/tool.py", must_exist=False)
            init_path = selfcode.guarded_path(f"{slice_dir}/__init__.py", must_exist=False)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(str(exc))
        if tool_path.is_file():
            return ToolResult.failure(
                f"A tool called {name!r} already exists - improve it instead."
            )
        context.log(f"self_develop: generating new tool {name!r}")
        prompt = (
            f"{_CONVENTIONS}\n"
            f"Write the complete content of src/muharraqi/tools/{name}/tool.py: "
            f"a new tool named {name!r} that achieves this goal: {goal}\n"
            "Return ONLY the file content - no explanations, no fences."
        )
        generated, error = generate_text(prompt)
        if error:
            return ToolResult.failure(f"Generation failed: {error}")
        new_source = _clean(generated)
        if "@tool(" not in new_source or "ToolResult" not in new_source:
            return ToolResult.failure(
                "The generated code is not a valid tool slice (no @tool "
                "registration) - refused, nothing was written."
            )
        try:
            selfcode.apply_change(init_path, "")
            selfcode.apply_change(tool_path, new_source)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(f"The generated tool was rejected: {exc}.")
        return ToolResult.ok(
            f"Created the {name!r} tool ({len(new_source.splitlines())} lines). "
            "It compiles, but it is NOT active until a restart - say 'restart "
            "yourself' to load it, and treat it as unproven until tried."
        )

    return ToolResult.failure(f"Unknown mode {mode!r}. Use 'improve' or 'new_tool'.")
