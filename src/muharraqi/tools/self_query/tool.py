"""Answer questions about the assistant itself - from live state, never memory.

"What can you do?" is exactly the question a stale memory answers worst: the
old project would confidently describe tools it no longer had, and deny ones
it did. This tool ends that argument by reading the registry the model is
ACTUALLY wired to this session, so the answer cannot drift from the truth.

Three depths:

* no topic - the roster, grouped for speech, with the honest count;
* a tool name (fuzzy) - that tool's real description, arguments, and timeout;
* 'prompt' - how the system instruction was assembled just now, step by step,
  including any step that failed: the ``--check`` self-audit, speakable.

Memory questions stay with ``memory_status``; this tool is about capability.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult, ToolSpec
from muharraqi.kernel.prompt import PromptContext, assemble
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry, default_registry, tool

#: Human grouping for the overview. A tool absent here lands in "other" -
#: the roster itself always comes from the live registry, never this map.
_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("system and desktop", (
        "system_status", "computer_settings", "computer_control",
        "android_control", "manage_monitor", "screen_process", "mic_check",
    )),
    ("web and media", (
        "web_search", "open_web", "youtube_video", "browser_control",
        "weather", "video_understand",
    )),
    ("files and code", (
        "file_controller", "file_processor", "code_helper", "terminal",
        "multi_terminal", "open_app",
    )),
    ("memory and self", (
        "save_memory", "memory_status", "second_mind", "reminder",
        "failure_report", "self_query",
    )),
    ("self-modification", (
        "self_edit", "self_develop", "self_expand", "self_heal",
        "learn_capability", "capability_run", "capability_catalog",
        "skill_installer", "feature_hub", "restart_self",
    )),
)


def _registry() -> ToolRegistry:
    """The live registry. Injectable seam for tests."""
    return default_registry


def _find_spec(topic: str, specs: list[ToolSpec]) -> ToolSpec | None:
    """Exact name first, then substring - 'screen' finds screen_process."""
    wanted = topic.lower().replace(" ", "_")
    for spec in specs:
        if spec.name == wanted:
            return spec
    for spec in specs:
        if wanted in spec.name or spec.name in wanted:
            return spec
    return None


def _overview(specs: list[ToolSpec]) -> str:
    named = {spec.name for spec in specs}
    lines: list[str] = []
    for label, members in _GROUPS:
        present = [name for name in members if name in named]
        if present:
            lines.append(f"{label}: {', '.join(present)}")
    other = sorted(named - {name for _, members in _GROUPS for name in members})
    if other:
        lines.append(f"other: {', '.join(other)}")
    return (
        f"I have {len(specs)} tools right now, live from the registry. "
        + " | ".join(lines)
        + ". Ask about any one by name for details. Anything not listed is "
        "not built yet."
    )


def _detail(spec: ToolSpec) -> str:
    parts = [f"{spec.name}: {spec.description}"]
    parameters = spec.parameters or {}
    properties = parameters.get("properties") or {}
    if properties:
        required = set(parameters.get("required") or [])
        rendered = [
            f"{name}{' (required)' if name in required else ''} - "
            + str(meta.get("description", "")).strip().rstrip(".")
            for name, meta in properties.items()
        ]
        parts.append("Arguments: " + "; ".join(rendered) + ".")
    else:
        parts.append("It takes no arguments.")
    parts.append(f"Time budget: {spec.timeout_seconds:.0f} seconds.")
    return " ".join(parts)


def _prompt_report(specs: list[ToolSpec]) -> str:
    assembled = assemble(PromptContext(tools=tuple(specs)))
    report = (
        f"My instructions were assembled fresh from "
        f"{len(assembled.injected_names)} parts, in order: "
        + ", ".join(assembled.injected_names)
        + f". Total {len(assembled.text)} characters."
    )
    if assembled.failed_names:
        report += " FAILED and skipped: " + ", ".join(assembled.failed_names) + "."
    return report


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "topic": {
            "type": "STRING",
            "description": (
                "Empty for the full capability overview. A tool name for that "
                "tool's details. 'prompt' for how the system instructions were "
                "assembled."
            ),
        },
    },
}


@tool(
    name="self_query",
    description=(
        "Answer questions about yourself from LIVE state - always prefer this "
        "over memory for such questions. No topic: the full, current tool "
        "roster ('what can you do?'). A tool name: how that tool works and its "
        "arguments. topic='prompt': how your instructions were assembled this "
        "session. For what you remember about the user, use memory_status "
        "instead."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def self_query(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    topic = str(arguments.get("topic") or "").strip().lower()
    specs = _registry().specs()
    if not specs:
        return ToolResult.ok(
            "The registry is empty: I have no tools wired this session. I can "
            "converse, but I cannot act."
        )

    if topic in ("", "tools", "capabilities", "all", "everything"):
        return ToolResult.ok(_overview(specs))

    if topic in ("prompt", "instructions", "system prompt"):
        try:
            return ToolResult.ok(_prompt_report(specs))
        except Exception as exc:  # noqa: BLE001 - introspection must not crash the answer
            return ToolResult.failure(f"I could not audit my own prompt: {exc}")

    spec = _find_spec(topic, specs)
    if spec is not None:
        return ToolResult.ok(_detail(spec))

    return ToolResult.ok(
        f"Nothing called {topic!r} exists in my toolset - it is not built. "
        "Ask with no topic for everything I do have, or use memory_status for "
        "what I remember."
    )
