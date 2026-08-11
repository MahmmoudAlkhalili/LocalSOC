"""Control YouTube: play a video, search, or open trending.

The open/search paths use the default browser and always work. Summarising a
video's content needs a downloader and a model call (the media extra), so
until that lands this tool says plainly that it can play and search but not
yet summarise - rather than inventing a summary it never watched.
"""

from __future__ import annotations

import webbrowser
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote_plus

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: Injectable seam so tests never open a real browser.
_open_url = webbrowser.open


def _is_url(text: str) -> bool:
    return "youtube.com" in text or "youtu.be" in text or text.startswith("http")


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "play, search, trending, or summarize.",
        },
        "query": {
            "type": "STRING",
            "description": "A search phrase, or a YouTube URL for play/summarize.",
        },
    },
    "required": ["action"],
}


@tool(
    name="youtube_video",
    description=(
        "Control YouTube: play a video (by search phrase or URL), search for "
        "videos, or open trending. Use when the user wants to watch, play, or "
        "find something on YouTube."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def youtube_video(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    query = str(arguments.get("query") or "").strip()

    if action == "trending":
        _open_url("https://www.youtube.com/feed/trending")
        return ToolResult.ok("Opened YouTube trending.")

    if action == "search":
        if not query:
            return ToolResult.failure("Nothing to search for.")
        _open_url(f"https://www.youtube.com/results?search_query={quote_plus(query)}")
        return ToolResult.ok(f"Searched YouTube for {query!r}.")

    if action == "play":
        if not query:
            return ToolResult.failure("Nothing to play.")
        if _is_url(query):
            _open_url(query)
        else:
            # 'Search + play the first hit' without an API key: the results
            # page autoplays nothing, so open the search and let the user pick.
            _open_url(f"https://www.youtube.com/results?search_query={quote_plus(query)}")
        return ToolResult.ok(f"Opened YouTube for {query!r}.")

    if action == "summarize":
        return ToolResult.failure(
            "I cannot summarise a video yet - that needs the media downloader, "
            "which is not built. I can play or search YouTube for you now."
        )

    return ToolResult.failure(
        f"Unknown action {action!r}. Use play, search, trending, or summarize."
    )
