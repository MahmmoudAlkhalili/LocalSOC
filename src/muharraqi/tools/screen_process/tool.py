"""Take a screenshot, and optionally look at what is on it.

Two intents, one tool:

* "take a screenshot" - capture the screen and SAVE it as a PNG the user can
  open. This always works with just the screenshot backend; no vision call, no
  API quota, no network.
* "what is on my screen / read this error" - capture, then ask a vision model
  about it and speak the answer. This additionally needs a Gemini key.

The distinction is the ``question`` argument: none means just save the file;
a real question means save AND describe. Even when the vision call fails
(quota, network), the screenshot is already saved - so "take a screenshot"
never fails on an API problem.

Optional pieces degrade honestly: the screenshot backend is the ``control``
extra; the vision client is the ``live`` extra. Keys come from the environment
(primary plus the spare pool) exactly as the rest of the system reads them.
"""

from __future__ import annotations

import io
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.dotenv import load_dotenv
from muharraqi.config.paths import resolve_paths
from muharraqi.config.settings import API_KEY_ENV_VARS
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_VISION_MODEL = "gemini-2.0-flash"

#: Phrases the model may pass as a "question" that really just mean "capture
#: it" - so a plain screenshot request never spends a vision call.
_CAPTURE_ONLY = {
    "",
    "take a screenshot",
    "screenshot",
    "capture the screen",
    "capture screen",
}


def _api_keys() -> list[str]:
    """Every usable Gemini key: the primary, then the spare pool - so a quota
    limit on one key falls through to the next instead of failing the look."""
    import os

    env = {**load_dotenv(), **os.environ}
    keys: list[str] = []
    for name in API_KEY_ENV_VARS:
        value = (env.get(name) or "").strip()
        if value:
            keys.append(value)
    for spare in (env.get("MUHARRAQI_GEMINI_API_KEYS") or "").split(","):
        spare = spare.strip()
        if spare:
            keys.append(spare)
    return list(dict.fromkeys(keys))  # order preserved, duplicates dropped


def _capture_png() -> bytes:
    """Grab the screen as PNG bytes. Injectable seam for tests."""
    import pyautogui

    image = pyautogui.screenshot()
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _save_png(png: bytes) -> Path:
    """Write the capture to a discoverable, timestamped file and return it.

    Prefers the user's Pictures folder (where a person looks for screenshots);
    falls back to the data directory. Injectable seam for tests."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"muharraqi-screenshot-{stamp}.png"
    pictures = Path.home() / "Pictures"
    folder = pictures if pictures.is_dir() else resolve_paths().state_dir / "screenshots"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(png)
    return path


def _describe(png: bytes, question: str, api_key: str) -> str:
    """Ask Gemini about the screenshot. Injectable seam for tests."""
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    # Invariant list types in the SDK signature reject list[Part]; Any sidesteps
    # the invariance without loosening anything the runtime cares about.
    contents: list[Any] = [
        types.Part.from_bytes(data=png, mime_type="image/png"),
        types.Part.from_text(text=question),
    ]
    response = client.models.generate_content(model=_VISION_MODEL, contents=contents)
    return (getattr(response, "text", "") or "").strip()


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "question": {
            "type": "STRING",
            "description": (
                "Leave empty to just take and save a screenshot. Provide a "
                "question ('what error is shown', 'describe the screen') to "
                "also have the screen read and answered."
            ),
        },
    },
}


@tool(
    name="screen_process",
    description=(
        "Take a screenshot of the screen and save it as an image file. If a "
        "question is given, also look at the screen and answer it - read an "
        "error message, describe a window, say what the user is looking at. "
        "Use for 'take a screenshot', 'what is on my screen', or 'read the "
        "error'. Call this ONCE per request and wait for the result."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def screen_process(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    raw_question = str(arguments.get("question") or "").strip()
    capture_only = raw_question.lower() in _CAPTURE_ONLY

    # Capture first: this is the part "take a screenshot" actually needs, and
    # it must not depend on any API being reachable.
    try:
        png = _capture_png()
    except ImportError:
        return ToolResult.failure(
            "Screen capture is unavailable. Install it with: pip install -e .[control]"
        )
    except Exception as exc:  # noqa: BLE001 - a capture failure is one honest answer
        return ToolResult.failure(f"Could not capture the screen: {exc}")

    try:
        saved = _save_png(png)
        saved_note = f"Saved a screenshot to {saved}."
    except Exception as exc:  # noqa: BLE001 - a save failure is one honest answer
        saved = None
        saved_note = f"(could not save the screenshot file: {exc})"

    # Plain screenshot request: done, no vision call spent.
    if capture_only:
        return ToolResult.ok(saved_note)

    # A real question: also describe, rotating keys so a quota limit on one
    # falls through. The screenshot is already saved, so a vision failure is a
    # partial success, not a total one.
    keys = _api_keys()
    if not keys:
        return ToolResult.ok(
            saved_note + " I cannot read it aloud without a vision API key, "
            "but the image is saved."
        )

    last_error = "no key attempted"
    for key in keys:
        try:
            description = _describe(png, raw_question, key)
        except ImportError:
            return ToolResult.ok(
                saved_note + " (the vision client is not installed: "
                "pip install -e .[live])"
            )
        except Exception as exc:  # noqa: BLE001 - try the next key, then report honestly
            last_error = str(exc)
            continue
        answer = description or "I could not make out anything specific on the screen."
        return ToolResult.ok(f"{answer} {saved_note}")

    return ToolResult.ok(
        f"{saved_note} I could not read it aloud - the vision model failed on "
        f"every key: {last_error}"
    )
