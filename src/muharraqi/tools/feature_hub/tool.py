"""The index of everything integrated - built-in, learned, and grafted.

One place that answers "what has been added to you, from where, and is it
active yet?": the live registry (built-ins plus activated ext_* slices),
the learned-capability store, installed skills, cloned external repos, and
- crucially - what exists on disk but is still WAITING for a restart. The
last part keeps the honesty chain intact: self_develop and self_expand
create tools that are not alive yet, and this hub is where that state is
visible instead of forgotten.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import capability_store, selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry, default_registry, tool


def _registry() -> ToolRegistry:
    """The live registry. Injectable seam for tests."""
    return default_registry


def _slices_on_disk() -> list[str]:
    tools_dir = selfcode.project_root() / "src" / "muharraqi" / "tools"
    if not tools_dir.is_dir():
        return []
    return sorted(
        child.name
        for child in tools_dir.iterdir()
        if child.is_dir() and (child / "tool.py").is_file()
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "detail": {
            "type": "STRING",
            "description": "Optional: 'pending' for only what awaits a restart.",
        },
    },
}


@tool(
    name="feature_hub",
    description=(
        "The index of everything integrated: built-in tools, ext_* tools "
        "grafted from repos, learned capabilities, installed skills, and "
        "what is on disk but still waiting for a restart to activate. Use "
        "for 'what have you learned/integrated?' and to check whether a new "
        "tool is live yet. detail='pending' lists only the waiting items."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def feature_hub(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    detail = str(arguments.get("detail") or "").strip().lower()

    registry = _registry()
    live = set(registry.names())
    on_disk = _slices_on_disk()
    pending = [name for name in on_disk if name not in live]

    if detail == "pending":
        if not pending:
            return ToolResult.ok("Nothing is waiting on a restart - everything is live.")
        return ToolResult.ok(
            f"Waiting for a restart to activate: {', '.join(pending)}. Say "
            "'restart yourself' to load them."
        )

    grafted = sorted(name for name in live if name.startswith("ext_"))
    capabilities = capability_store.load_all()
    learned = [c for c in capabilities if c.get("kind") in ("knowledge", "script")]
    skills = [c for c in capabilities if c.get("kind") == "skill"]
    repos_dir = resolve_paths().state_dir / "external_repos"
    repos = sorted(p.name for p in repos_dir.iterdir() if p.is_dir()) if repos_dir.is_dir() else []

    parts = [f"{len(live)} live tool(s) ({len(grafted)} grafted from repos)"]
    if grafted:
        parts.append(f"grafted: {', '.join(grafted)}")
    parts.append(
        f"{len(learned)} learned capabilit(ies), {len(skills)} installed skill(s)"
    )
    if repos:
        parts.append(f"cloned repos: {', '.join(repos)}")
    if pending:
        parts.append(f"WAITING FOR RESTART: {', '.join(pending)}")
    return ToolResult.ok(". ".join(parts) + ".")
