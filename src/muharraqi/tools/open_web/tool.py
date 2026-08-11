"""Open a web page or a web search in the user's default browser."""

from __future__ import annotations

import webbrowser
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote_plus

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: Injectable seam so tests never launch a real browser.
_open_url = webbrowser.open

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "url": {
            "type": "STRING",
            "description": "The exact page to open, e.g. 'https://github.com'.",
        },
        "query": {
            "type": "STRING",
            "description": "A web search to run instead of a direct URL.",
        },
    },
}


@tool(
    name="open_web",
    description=(
        "Open a web page or a web search in the user's default browser. Pass "
        "'url' for an exact page, or 'query' to search the web. Use whenever "
        "the user asks to open a site, look something up in the browser, or "
        "search for something visually."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def open_web(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    url = str(arguments.get("url") or "").strip()
    query = str(arguments.get("query") or "").strip()

    if not url and not query:
        return ToolResult.failure("Nothing to open: give a url or a query.")

    if not url:
        url = f"https://www.google.com/search?q={quote_plus(query)}"
    elif "://" not in url:
        # 'github.com' is a valid ask; a bare scheme-less string opens nothing.
        url = f"https://{url}"

    opened = _open_url(url)
    if not opened:
        return ToolResult.failure(f"The system refused to open {url}.")
    target = query or url
    return ToolResult.ok(f"Opened {target} in the browser.")
