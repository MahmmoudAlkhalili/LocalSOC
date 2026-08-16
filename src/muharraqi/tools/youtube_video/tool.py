"""Control YouTube: play a video, search, or open trending.

The open/search paths use the default browser and always work. Summarising
belongs to ``video_understand`` (which actually watches videos) - but a live
session showed the model picking THIS tool for "summarize the video", hitting
a redirect message, and then telling the user to call the other tool - which
a user cannot do. So summarize now DELEGATES: whichever tool the model picks,
the video gets watched. The redirect that relied on model cooperation is gone.
"""

from __future__ import annotations

import webbrowser
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote_plus

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool
from muharraqi.tools.video_understand.tool import video_understand

#: Injectable seam so tests never open a real browser.
_open_url = webbrowser.open

#: Injectable seam so tests can watch the delegation without a real model.
_summarize_delegate = video_understand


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
        "find something on YouTube. action='summarize' works but simply runs "
        "video_understand - prefer calling video_understand directly for "
        "summaries and questions about a video's content."
    ),
    parameters=_SCHEMA,
    # Summarize delegates to video_understand, which may download and watch a
    # whole video - the budget must cover the slowest delegated path.
    timeout_seconds=180.0,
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
        if not query:
            return ToolResult.failure("Which video? I need the link to summarize it.")
        # Hand the whole job to the tool that can actually watch the video.
        outcome = _summarize_delegate(
            {"path": query, "question": "Summarize this video: what happens, what is said."},
            context,
        )
        return outcome if isinstance(outcome, ToolResult) else ToolResult.ok(str(outcome))

    return ToolResult.failure(
        f"Unknown action {action!r}. Use play, search, trending, or summarize."
    )
