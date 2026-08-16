"""Understand a video or image: a local file, or a link from any platform.

Three routes into the same question-answering:

* a LOCAL file - inline bytes for small files, the Files API for large ones;
* a YOUTUBE link - handed straight to Gemini, which watches it server-side
  (no download, no extra tooling; public videos only);
* any OTHER platform link (TikTok, Instagram, X, ...) - downloaded with
  yt-dlp into the state cache, then treated as a local file.

Keys rotate through the shared pool, so one quota-limited key falls through
to the next. Every failure mode has one honest sentence: a login-walled link
says it needs a login, a missing downloader names its install, an oversized
video says it is too big - nothing is ever summarised unwatched.
"""

from __future__ import annotations

import mimetypes
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from muharraqi.config.keys import gemini_keys
from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MODEL = "gemini-2.5-flash"
_INLINE_LIMIT = 19_000_000  # the API caps inline requests at ~20 MB
_UPLOAD_WAIT_S = 90.0
_DOWNLOAD_TIMEOUT_S = 120
_MAX_DOWNLOAD = "190m"  # yt-dlp --max-filesize: refuse monsters before pulling them
_DEFAULT_QUESTION = "Describe this: what is shown, what happens, and anything said."

_YOUTUBE_RE = re.compile(r"(youtube\.com/(watch|shorts|live)|youtu\.be/)", re.IGNORECASE)

#: Where a spoken file name is looked for when the path is not absolute.
_SEARCH_DIRS = ("Desktop", "Downloads", "Videos", "Pictures", "Documents", "")

#: Strings yt-dlp emits when a link needs a login / is private / geo-blocked.
_LOGIN_MARKERS = (
    "login required", "log in", "sign in", "requires authentication",
    "private video", "private account", "members-only", "age-restricted",
    "not available in your country", "geo restricted", "geo-restricted",
    "you must be logged in", "rate-limit reached",
)


def _api_keys() -> list[str]:
    """Every usable Gemini key. Discovery lives in config.keys."""
    return gemini_keys()


def _is_url(spoken: str) -> bool:
    return spoken.lower().startswith(("http://", "https://"))


def _find_file(spoken: str) -> Path | None:
    """Resolve a spoken path: as given, then in the folders people mean."""
    path = Path(spoken).expanduser()
    if path.is_file():
        return path
    if path.is_absolute():
        return None
    home = Path.home()
    for folder in _SEARCH_DIRS:
        candidate = home / folder / spoken if folder else home / spoken
        if candidate.is_file():
            return candidate
    return None


def _ask_media(path: Path, mime: str, question: str, api_key: str) -> str:
    """Show a local file to the vision model and ask. Injectable seam for tests."""
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    if path.stat().st_size <= _INLINE_LIMIT:
        contents: list[Any] = [
            types.Part.from_bytes(data=path.read_bytes(), mime_type=mime),
            types.Part.from_text(text=question),
        ]
        response = client.models.generate_content(model=_MODEL, contents=contents)
        return (getattr(response, "text", "") or "").strip()

    uploaded = client.files.upload(file=path)
    deadline = time.monotonic() + _UPLOAD_WAIT_S
    while getattr(getattr(uploaded, "state", None), "name", "") == "PROCESSING":
        if time.monotonic() > deadline:
            raise TimeoutError("the video is still processing after upload")
        time.sleep(2)
        uploaded = client.files.get(name=uploaded.name or "")
    big_contents: list[Any] = [uploaded, types.Part.from_text(text=question)]
    response = client.models.generate_content(model=_MODEL, contents=big_contents)
    return (getattr(response, "text", "") or "").strip()


def _ask_youtube(url: str, question: str, api_key: str) -> str:
    """Hand a YouTube URL straight to Gemini. Injectable seam for tests."""
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    contents: list[Any] = [
        types.Part(file_data=types.FileData(file_uri=url)),
        types.Part.from_text(text=question),
    ]
    response = client.models.generate_content(model=_MODEL, contents=contents)
    return (getattr(response, "text", "") or "").strip()


def _download(url: str) -> Path:
    """Pull a non-YouTube video into the state cache with yt-dlp.

    Injectable seam for tests. Raises RuntimeError with one honest,
    speakable sentence for every way this can fail.
    """
    cache = resolve_paths().state_dir / "video_cache"
    cache.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable, "-m", "yt_dlp",
        "--no-playlist",
        "--max-filesize", _MAX_DOWNLOAD,
        "-f", "mp4/best",
        "-o", str(cache / "%(id)s.%(ext)s"),
        "--print", "after_move:filepath",
        "--no-simulate",
        "--quiet",
        url,
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=_DOWNLOAD_TIMEOUT_S
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "the download took too long - the video may be very large"
        ) from exc

    if completed.returncode != 0:
        noise = (completed.stderr or "").strip()
        lowered = noise.lower()
        if "no module named" in lowered:
            raise RuntimeError(
                "the video downloader is not installed. Run: pip install -e .[video]"
            )
        if any(marker in lowered for marker in _LOGIN_MARKERS):
            raise RuntimeError(
                "that link needs a login or is private - I can only watch public videos"
            )
        if "rehydration" in lowered or "unexpected response from webpage" in lowered:
            # The platform changed its page format and broke yt-dlp's extractor
            # - a recurring event, usually fixed upstream within days.
            raise RuntimeError(
                "this platform is currently blocking the downloader - a known "
                "yt-dlp issue that an update usually fixes within days "
                "(pip install -U --pre yt-dlp). Other platforms still work"
            )
        error_lines = [line for line in noise.splitlines() if "ERROR" in line.upper()]
        detail = (error_lines[-1] if error_lines else noise)[:220]
        raise RuntimeError(f"the download failed: {detail or 'unknown error'}")

    lines = [line for line in (completed.stdout or "").splitlines() if line.strip()]
    if lines:
        path = Path(lines[-1].strip())
        if path.is_file():
            return path
    raise RuntimeError("the download reported success but produced no file")


def _rotate(keys: list[str], attempt: Callable[[str], str]) -> tuple[str, str]:
    """(answer, error) across the key pool. Exactly one is non-empty."""
    last_error = "no key attempted"
    for key in keys:
        try:
            answer = attempt(key)
        except ImportError:
            return "", "The vision client is not installed. Run: pip install -e .[live]"
        except Exception as exc:  # noqa: BLE001 - the next key is the retry
            last_error = str(exc)
            continue
        if answer:
            return answer, ""
        last_error = "the model returned nothing"
    return "", f"every key failed: {last_error}"


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "path": {
            "type": "STRING",
            "description": (
                "A local video/image file (full path, or a name found on the "
                "Desktop, Downloads, Videos, Pictures) - OR a video link: "
                "YouTube, TikTok, Instagram, X, or any other platform."
            ),
        },
        "question": {
            "type": "STRING",
            "description": "What to find out. Empty means 'describe it'.",
        },
    },
    "required": ["path"],
}


@tool(
    name="video_understand",
    description=(
        "Watch a video and answer a question about it - what happens, what is "
        "said, what is shown. Takes a LOCAL file, a YOUTUBE link (watched "
        "directly), or a link from ANY other platform (TikTok, Instagram, X - "
        "downloaded, then watched). Use for 'summarize this video', 'what's in "
        "this clip', with a link or a file. Public videos only. Also reads "
        "local images."
    ),
    parameters=_SCHEMA,
    timeout_seconds=180.0,
)
def video_understand(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    spoken = str(arguments.get("path") or "").strip()
    if not spoken:
        return ToolResult.failure("Which video? I need a link or a file path.")
    question = str(arguments.get("question") or "").strip() or _DEFAULT_QUESTION

    keys = _api_keys()
    if not keys:
        return ToolResult.failure(
            "No vision API key is configured, so I cannot watch anything. "
            "Set GEMINI_API_KEY."
        )

    if _is_url(spoken):
        if _YOUTUBE_RE.search(spoken):
            context.log("video_understand: watching a YouTube link")
            answer, error = _rotate(keys, lambda key: _ask_youtube(spoken, question, key))
            if error:
                return ToolResult.failure(f"I could not watch that YouTube video - {error}")
            return ToolResult.ok(answer)

        context.log("video_understand: downloading the video first")
        try:
            local = _download(spoken)
        except RuntimeError as exc:
            return ToolResult.failure(f"I could not fetch that video - {exc}")
        mime = mimetypes.guess_type(local.name)[0] or "video/mp4"
        answer, error = _rotate(keys, lambda key: _ask_media(local, mime, question, key))
        if error:
            return ToolResult.failure(f"I fetched the video but could not watch it - {error}")
        return ToolResult.ok(answer)

    path = _find_file(spoken)
    if path is None:
        return ToolResult.failure(
            f"I could not find {spoken!r} - not as given, nor on the Desktop, "
            "Downloads, Videos, or Pictures."
        )

    mime = mimetypes.guess_type(path.name)[0] or ""
    if not mime.startswith(("video/", "image/")):
        return ToolResult.failure(
            f"{path.name} is not a video or image file. For documents use "
            "file_processor."
        )

    context.log(f"video_understand: analysing {path.name}")
    answer, error = _rotate(keys, lambda key: _ask_media(path, mime, question, key))
    if error:
        return ToolResult.failure(f"I could not analyse {path.name} - {error}")
    return ToolResult.ok(answer)
