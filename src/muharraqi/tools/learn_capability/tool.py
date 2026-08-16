"""Learn a capability from a URL - a technique the assistant can keep.

The LEARN loop from the old project, rebuilt honestly: a video link is
watched through ``video_understand``, an article is fetched and stripped to
text; either way the content is distilled by the API pool into a NAMED
capability - description, ordered steps, and (only when the technique is
genuinely automatable) a small Python script.

The honesty line the old version blurred, drawn hard here: a capability
whose script survived the compile check is saved as runnable; everything
else is saved as KNOWLEDGE - recitable steps, never pretended to be
executable. The result says which one the user got.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import capability_store
from muharraqi.tools.api_pool import generate_text
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool
from muharraqi.tools.video_understand.tool import video_understand

_PAGE_CAP = 12_000

_VIDEO_HOSTS = ("youtube.com", "youtu.be", "tiktok.com", "instagram.com", "vimeo.com")

#: Watches the video and reports its content. Injectable seam for tests.
_watch = video_understand


def _fetch_page(url: str) -> str:
    """Fetch a page and strip it to readable text. Injectable seam for tests."""
    request = urllib.request.Request(url, headers={"User-Agent": "muharraqi/0.1"})
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read().decode("utf-8", errors="replace")
    raw = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", raw)
    raw = re.sub(r"(?s)<[^>]+>", " ", raw)
    return re.sub(r"\s+", " ", raw).strip()[:_PAGE_CAP]


def _distill(content: str, source: str, wanted_name: str) -> dict[str, Any]:
    """Content -> {name, description, steps, script} via the pool.

    Raises ValueError with an honest sentence when distillation fails.
    """
    naming = (
        f'The user insists the capability is named {wanted_name!r} - use that name.'
        if wanted_name
        else "Choose a short snake_case name for it."
    )
    prompt = (
        "Extract the practical technique from this content as ONE JSON object "
        'with exactly these keys: "name" (short snake_case), "description" '
        '(one sentence), "steps" (ordered list of concrete steps a person '
        'follows), "script" (a small standalone Python 3 script that performs '
        "the technique IF AND ONLY IF it is genuinely automatable with the "
        "standard library - otherwise an empty string; never fake it). "
        f"{naming} Answer with ONLY the JSON object.\n"
        f"--- CONTENT from {source} ---\n{content}"
    )
    answer, error = generate_text(prompt)
    if error:
        raise ValueError(f"distillation failed: {error}")
    text = answer.strip()
    text = re.sub(r"^```[a-zA-Z]*\r?\n?", "", text)
    text = re.sub(r"\r?\n?```$", "", text).strip()
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("the distiller returned malformed JSON - nothing was saved") from exc
    if not isinstance(loaded, dict) or not loaded.get("steps"):
        raise ValueError("the distiller found no concrete steps - nothing was saved")
    return loaded


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "url": {
            "type": "STRING",
            "description": "The video or article to learn the technique from.",
        },
        "name": {
            "type": "STRING",
            "description": "Optional: what the user wants the capability called (wins).",
        },
    },
    "required": ["url"],
}


@tool(
    name="learn_capability",
    description=(
        "Learn a technique from a URL (video or article) and keep it as a "
        "named capability: description, ordered steps, and - only when truly "
        "automatable - a runnable script. Use for 'learn this', 'اتعلم هالشي'. "
        "Run learned ones with capability_run; list them with "
        "capability_catalog. Be honest about which kind was saved: runnable "
        "script, or knowledge to recite."
    ),
    parameters=_SCHEMA,
    timeout_seconds=180.0,
)
def learn_capability(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    url = str(arguments.get("url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return ToolResult.failure("I need a real URL to learn from.")
    wanted_name = str(arguments.get("name") or "").strip()

    if any(host in url.lower() for host in _VIDEO_HOSTS):
        context.log("learn_capability: watching the video")
        watched = _watch(
            {"path": url, "question": (
                "Describe the technique taught in this video as concrete, "
                "ordered steps, with every command, ingredient, or setting "
                "mentioned."
            )},
            context,
        )
        if isinstance(watched, ToolResult) and watched.failed:
            return ToolResult.failure(f"I could not watch the source: {watched.text}")
        content = watched.text if isinstance(watched, ToolResult) else str(watched)
    else:
        context.log("learn_capability: reading the page")
        try:
            content = _fetch_page(url)
        except Exception as exc:  # noqa: BLE001 - one honest fetch failure
            return ToolResult.failure(f"I could not fetch that page: {exc}")
        if len(content) < 200:
            return ToolResult.failure(
                "That page has almost no readable text - nothing to learn from."
            )

    try:
        distilled = _distill(content, url, wanted_name)
    except ValueError as exc:
        return ToolResult.failure(str(exc))

    name = wanted_name or str(distilled.get("name", "")).strip() or "learned_capability"
    script = str(distilled.get("script") or "").strip()
    try:
        slug = capability_store.save(
            name,
            description=str(distilled.get("description", "")).strip(),
            kind="script" if script else "knowledge",
            steps=[str(step) for step in distilled.get("steps", [])],
            source=url,
            script=script or None,
        )
    except SyntaxError:
        # The script the model wrote does not compile: keep the knowledge,
        # drop the broken script, and say so.
        slug = capability_store.save(
            name,
            description=str(distilled.get("description", "")).strip(),
            kind="knowledge",
            steps=[str(step) for step in distilled.get("steps", [])],
            source=url,
        )
        return ToolResult.ok(
            f"Learned {slug!r} as knowledge ({len(distilled.get('steps', []))} "
            "steps). The generated script did not compile, so I kept the steps "
            "and dropped it - honest knowledge beats a broken script."
        )

    if script:
        return ToolResult.ok(
            f"Learned {slug!r} as a RUNNABLE capability "
            f"({len(distilled.get('steps', []))} steps + a script). Say 'run "
            f"{name}' to execute it."
        )
    return ToolResult.ok(
        f"Learned {slug!r} as knowledge ({len(distilled.get('steps', []))} "
        "steps). It is not automatable, so I can recite and guide, not run it."
    )
