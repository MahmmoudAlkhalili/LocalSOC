"""List the learned capabilities - what was taught, not what was shipped.

The shipped tool roster is ``self_query``'s job; this catalog covers what the
assistant has LEARNED at runtime: capabilities distilled from URLs and
installed skills, each honestly labelled runnable or knowledge-only.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import capability_store
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "name": {
            "type": "STRING",
            "description": "Optional: one capability to describe in detail.",
        },
    },
}


@tool(
    name="capability_catalog",
    description=(
        "List everything LEARNED at runtime (learn_capability results and "
        "installed skills), each marked runnable or knowledge-only. Give a "
        "name for one capability's details and steps. For the built-in tool "
        "roster use self_query instead."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def capability_catalog(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    wanted = str(arguments.get("name") or "").strip()

    if wanted:
        capability = capability_store.find(wanted)
        if capability is None:
            return ToolResult.failure(f"Nothing learned is called {wanted!r}.")
        steps = capability.get("steps") or []
        numbered = "; ".join(f"{i}. {s}" for i, s in enumerate(steps, start=1))
        runnable = "runnable script" if capability.get("script") else "knowledge only"
        return ToolResult.ok(
            f"{capability['slug']} ({runnable}, from {capability.get('source', '?')}): "
            f"{capability.get('description', '')} Steps: {numbered or 'none recorded'}"
        )

    everything = capability_store.load_all()
    if not everything:
        return ToolResult.ok(
            "Nothing learned yet. Teach me with learn_capability and a URL, "
            "or install a skill with skill_installer."
        )
    parts = [
        f"{c['slug']} ({'runnable' if c.get('script') else 'knowledge'})"
        for c in everything
    ]
    return ToolResult.ok(
        f"{len(everything)} learned capabilit(ies): " + ", ".join(parts)
        + ". Ask about one by name for its steps."
    )
