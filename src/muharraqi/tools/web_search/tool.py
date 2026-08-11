"""Search the web - the assistant's window onto anything after its training.

Primary path: a dedicated search provider (Tavily, then Brave) when its key is
configured. Fallback: Gemini's built-in Google Search grounding, which runs on
the same API key the voice session already uses - so even with no search key
at all, search still works as long as the assistant can talk.

With no key of any kind it degrades honestly - it says it cannot search rather
than inventing results, which the honesty doctrine forbids above all for facts.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from muharraqi.config.dotenv import load_dotenv
from muharraqi.config.settings import API_KEY_ENV_VARS
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_RESULTS = 5
_GROUNDING_MODEL = "gemini-2.5-flash"


def _env(name: str) -> str:
    import os

    return (os.environ.get(name) or load_dotenv().get(name, "")).strip()


def _gemini_key() -> str:
    for name in API_KEY_ENV_VARS:
        value = _env(name)
        if value:
            return value
    return ""


def _search_grounded(query: str, key: str, *, news: bool) -> str:
    """Gemini Google Search grounding. Injectable seam for tests."""
    from google import genai

    prompt = (
        f"Search the web and answer concisely: {query}. "
        "Give the key facts and, where relevant, when they are as of."
    )
    if news:
        prompt = f"Search the latest news and summarise concisely: {query}."
    client = genai.Client(api_key=key)
    response = client.models.generate_content(
        model=_GROUNDING_MODEL,
        contents=prompt,
        config={"tools": [{"google_search": {}}]},
    )
    # The SDK's response shape is deeply optional; a direct .text on the
    # response is the resilient read, falling back to walking the parts.
    text = getattr(response, "text", None)
    if text:
        return str(text).strip()
    candidates = getattr(response, "candidates", None) or []
    pieces: list[str] = []
    for candidate in candidates:
        content = getattr(candidate, "content", None)
        for part in getattr(content, "parts", None) or []:
            piece = getattr(part, "text", None)
            if piece:
                pieces.append(str(piece))
    return "".join(pieces).strip()


def _http_json(
    url: str, *, data: bytes | None = None, headers: Mapping[str, str]
) -> dict[str, Any]:
    """Injectable seam: tests replace this to avoid the network."""
    request = urllib.request.Request(url, data=data, headers=dict(headers))
    with urllib.request.urlopen(request, timeout=15) as response:
        loaded = json.loads(response.read().decode("utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("unexpected response shape")
    return loaded


def _search_tavily(query: str, key: str, *, news: bool) -> str:
    payload = json.dumps(
        {
            "api_key": key,
            "query": query,
            "max_results": _MAX_RESULTS,
            "topic": "news" if news else "general",
            "include_answer": True,
        }
    ).encode("utf-8")
    body = _http_json(
        "https://api.tavily.com/search",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "muharraqi/0.1"},
    )
    parts: list[str] = []
    answer = str(body.get("answer") or "").strip()
    if answer:
        parts.append(answer)
    for item in body.get("results") or []:
        title = str(item.get("title", "")).strip()
        content = str(item.get("content", "")).strip()
        if title or content:
            parts.append(f"{title}: {content[:300]}" if title else content[:300])
    return " | ".join(parts[: _MAX_RESULTS + 1])


def _search_brave(query: str, key: str, *, news: bool) -> str:
    kind = "news" if news else "web"
    url = (
        f"https://api.search.brave.com/res/v1/{kind}/search?"
        + urllib.parse.urlencode({"q": query, "count": _MAX_RESULTS})
    )
    body = _http_json(
        url,
        headers={
            "Accept": "application/json",
            "X-Subscription-Token": key,
            "User-Agent": "muharraqi/0.1",
        },
    )
    container = body.get("news" if news else "web") or {}
    parts: list[str] = []
    for item in container.get("results") or []:
        title = str(item.get("title", "")).strip()
        desc = str(item.get("description", "")).strip()
        if title or desc:
            parts.append(f"{title}: {desc[:300]}" if title else desc[:300])
    return " | ".join(parts[:_MAX_RESULTS])


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "query": {"type": "STRING", "description": "What to search for."},
        "mode": {
            "type": "STRING",
            "description": "'search' (default) for general facts, 'news' for current events.",
        },
    },
    "required": ["query"],
}


@tool(
    name="web_search",
    description=(
        "Search the web for current facts, events, prices, or anything the "
        "user asks about that you are not certain of - always prefer this over "
        "guessing. mode='news' for current events, 'search' for general "
        "questions. Speak the findings back in your own natural voice."
    ),
    parameters=_SCHEMA,
    timeout_seconds=25.0,
)
def web_search(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    query = str(arguments.get("query") or "").strip()
    if not query:
        return ToolResult.failure("Nothing to search: the query is empty.")
    news = str(arguments.get("mode") or "search").strip().lower() == "news"

    tavily = _env("TAVILY_API_KEY")
    brave = _env("BRAVE_API_KEY")
    gemini = _gemini_key()

    # Primary: a dedicated search provider when one is keyed.
    if tavily or brave:
        try:
            if tavily:
                found = _search_tavily(query, tavily, news=news)
            else:
                found = _search_brave(query, brave, news=news)
            if found:
                return ToolResult.ok(f"Results for {query!r} - {found}")
        except Exception as exc:  # noqa: BLE001 - fall through to grounding
            context.log(f"search provider failed, trying Gemini grounding: {exc}")

    # Fallback: Gemini Google Search grounding on the key we already have.
    if gemini:
        try:
            answer = _search_grounded(query, gemini, news=news)
            if answer:
                return ToolResult.ok(answer)
        except Exception as exc:  # noqa: BLE001 - a search failure is one honest answer
            return ToolResult.failure(f"The search provider could not be reached: {exc}")
        return ToolResult.ok(f"No results found for {query!r}.")

    if tavily or brave:
        return ToolResult.ok(f"No results found for {query!r}.")

    return ToolResult.failure(
        "Web search is not configured. Add a TAVILY_API_KEY (from tavily.com), "
        "or set GEMINI_API_KEY for grounded search. I will not invent results."
    )
