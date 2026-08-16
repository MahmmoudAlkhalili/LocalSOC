"""The second mind: a personal knowledge vault the assistant grows and queries.

Different from ``save_memory`` (small durable facts injected into every
prompt): the vault holds whole pieces of knowledge - an article, meeting
notes, a recipe, an explanation - too big for the prompt, recalled on demand
by keyword instead. Fully local: storing and recalling never touch a model or
the network, so what comes back is exactly what was put in.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.memory import vault
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_FILE_BYTES = 2_000_000  # a vault note is knowledge, not a data dump

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'remember' to store knowledge, 'recall' to search it, 'status'.",
        },
        "text": {
            "type": "STRING",
            "description": (
                "For 'remember': the knowledge to store. For 'recall': the question "
                "or keywords to search for."
            ),
        },
        "title": {"type": "STRING", "description": "Optional note title when remembering."},
        "path": {
            "type": "STRING",
            "description": "For 'remember': a text file to ingest instead of inline text.",
        },
    },
    "required": ["action"],
}


@tool(
    name="second_mind",
    description=(
        "The knowledge vault - a second mind. action='remember' stores a whole "
        "piece of knowledge (notes, an explanation, an article, a text file via "
        "path) for later. action='recall' searches everything stored and returns "
        "the most relevant notes - use it when the user asks about something "
        "taught or stored before. action='status' says how much is stored. "
        "Arabic and English both work."
    ),
    parameters=_SCHEMA,
    timeout_seconds=20.0,
)
def second_mind(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    text = str(arguments.get("text") or "").strip()
    title = str(arguments.get("title") or "").strip() or None
    path_arg = str(arguments.get("path") or "").strip()

    if action == "remember":
        origin = ""
        if path_arg:
            path = Path(path_arg).expanduser()
            if not path.is_file():
                return ToolResult.failure(f"There is no file at {path}.")
            if path.stat().st_size > _MAX_FILE_BYTES:
                return ToolResult.failure(
                    f"{path.name} is too large for the vault (over 2 MB of text)."
                )
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return ToolResult.failure(f"Could not read {path.name}: {exc}")
            title = title or path.stem
            origin = str(path)
        if not text:
            return ToolResult.failure("Nothing to remember: no text and no file given.")
        try:
            slug = vault.ingest(text, title=title, origin=origin)
        except ValueError as exc:
            return ToolResult.failure(str(exc))
        return ToolResult.ok(f"Stored in the vault as {slug!r}.")

    if action == "recall":
        if not text:
            return ToolResult.failure("Nothing to recall: give me a question or keywords.")
        found = vault.recall(text, limit=3)
        if not found:
            return ToolResult.ok(
                f"The vault has nothing about {text!r}. I only recall what was "
                "actually stored - I will not invent an answer."
            )
        parts = [f"{note['title']}: {note['snippet']}" for note in found]
        return ToolResult.ok("From the vault - " + " | ".join(parts))

    if action == "status":
        info = vault.status()
        if not info["notes"]:
            return ToolResult.ok("The vault is empty - nothing stored yet.")
        titles = ", ".join(info["titles"])
        return ToolResult.ok(
            f"The vault holds {info['notes']} note(s), about {info['chars']} "
            f"characters. Topics include: {titles}."
        )

    return ToolResult.failure(
        f"Unknown action {action!r}. Use 'remember', 'recall', or 'status'."
    )
