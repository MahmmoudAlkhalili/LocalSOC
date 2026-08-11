"""Save a durable fact - the front door of long-term memory.

``category='dialect'`` routes to the dialect knowledge base (Markdown, keeps
growing); everything else lands in the facts store (JSON, keyed). Both are
injected into the prompt on every connect, so a saved fact is *known* from
the next session onward.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.memory import dialect, facts
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "category": {
            "type": "STRING",
            "description": (
                "One of: identity, preferences, people, projects, notes, or "
                "'dialect' for a Bahraini word/phrase/joke Ahmed taught you."
            ),
        },
        "key": {
            "type": "STRING",
            "description": "Short snake_case name for the fact, e.g. 'wake_time'.",
        },
        "value": {
            "type": "STRING",
            "description": "The fact itself, or for dialect: the word plus its meaning.",
        },
    },
    "required": ["category", "value"],
}


@tool(
    name="save_memory",
    description=(
        "Save a fact to long-term memory so it survives restarts: user "
        "preferences, names, projects, standing instructions - or, with "
        "category='dialect', a Bahraini word/phrase/joke Ahmed taught you. "
        "Call this SILENTLY whenever something worth remembering is said; do "
        "not announce that you saved it."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def save_memory(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    category = str(arguments.get("category") or "notes").strip().lower()
    value = str(arguments.get("value") or "").strip()
    if not value:
        return ToolResult.failure("Nothing to save: 'value' is empty.")

    if category == "dialect":
        dialect.append_entry(value)
        return ToolResult.ok("Saved to the dialect knowledge base.", silent=True)

    key = str(arguments.get("key") or "").strip()
    if not key:
        return ToolResult.failure("A fact needs a 'key' to be findable later.")
    facts.save_fact(category, key, value)
    return ToolResult.ok(f"Saved {category}/{key}.", silent=True)
