"""Inspect and search every memory layer at once.

Answers both 'what do you remember about X' (search) and 'how is your memory
doing' (status) - from the REAL stores, so the answer is auditable against
the files themselves.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.memory import dialect, episodes, facts, journal
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_HITS = 6

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "query": {
            "type": "STRING",
            "description": (
                "What to search for across all memory layers. "
                "Omit for a status summary."
            ),
        },
    },
}


def _search(query: str) -> list[str]:
    needle = query.lower()
    hits: list[str] = []

    for category, entries in facts.load_facts().items():
        for key, record in entries.items():
            value = str(record.get("value", "")) if isinstance(record, dict) else ""
            if needle in f"{category} {key} {value}".lower():
                hits.append(f"fact {category}/{key}: {value}")

    for entry in journal.tail_entries():
        text = str(entry.get("text", ""))
        if needle in text.lower():
            stamp = str(entry.get("ts", ""))[:10]
            hits.append(f"journal {stamp} {entry.get('speaker', '?')}: {text[:80]}")

    for episode in episodes.recent_episodes(20):
        blob = " ".join(
            [str(episode.get("summary", ""))]
            + [str(item) for item in (episode.get("learned") or [])]
            + [str(item) for item in (episode.get("open_loops") or [])]
        )
        if needle in blob.lower():
            stamp = str(episode.get("ts", ""))[:10]
            hits.append(f"episode {stamp}: {str(episode.get('summary', ''))[:80]}")

    digest = dialect.prompt_digest()
    if digest and needle in digest.lower():
        hits.append("dialect knowledge base: contains a matching entry")

    return hits


@tool(
    name="memory_status",
    description=(
        "Search or inspect ALL memory layers at once: saved facts, the "
        "conversation journal, distilled episodes with open loops, and the "
        "dialect knowledge base. Pass 'query' to search ('what do you know "
        "about X'); omit it for a status summary of how much is remembered."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def memory_status(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    query = str(arguments.get("query") or "").strip()

    if query:
        hits = _search(query)
        if not hits:
            return ToolResult.ok(f"Nothing in any memory layer matches {query!r}.")
        shown = hits[:_MAX_HITS]
        suffix = f" (+{len(hits) - len(shown)} more)" if len(hits) > len(shown) else ""
        return ToolResult.ok("; ".join(shown) + suffix + ".")

    fact_count = sum(len(entries) for entries in facts.load_facts().values())
    journal_lines = len(journal.tail_entries())
    episode_list = episodes.recent_episodes(1000)
    loops = sum(len(episode.get("open_loops") or []) for episode in episode_list[-5:])
    has_dialect = dialect.prompt_digest() is not None

    return ToolResult.ok(
        f"{fact_count} saved fact(s), {journal_lines} recent journal line(s), "
        f"{len(episode_list)} episode(s) with {loops} open loop(s) in the last five, "
        f"dialect knowledge base {'growing' if has_dialect else 'empty'}."
    )
