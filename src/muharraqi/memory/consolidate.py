"""Session-end consolidation: raw journal in, one distilled episode out.

The sleep-cycle pattern: during the session everything is journalled
losslessly; afterwards a *cheap* model (the spare Groq keys - never the voice
loop's own quota) reads only the new lines and distills them into an episode
with a summary, lessons, and open loops.

A byte offset in ``consolidate_state.json`` marks how much journal has been
consumed, so each run reads only what is new, and a session too short to be
worth an episode is honestly skipped rather than padded into one.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from muharraqi.config.keys import GROQ_MODELS, groq_keys
from muharraqi.config.paths import resolve_paths
from muharraqi.memory import episodes, journal

__all__ = ["ConsolidationResult", "run"]

_log = logging.getLogger(__name__)

_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
_KEYS_ENV_VAR = "MUHARRAQI_GROQ_API_KEYS"

#: A session shorter than this many journal characters is not worth an episode.
_MIN_NEW_CHARS = 200
#: The distiller reads at most this much; a marathon session gets its tail.
_MAX_TRANSCRIPT_CHARS = 24_000

_DISTILL_INSTRUCTION = (
    "You distill one voice-assistant session between Ahmed (the user) and "
    "Muharraqi (his Bahraini assistant) into ONE JSON object with exactly "
    'these keys: "summary" (2-3 sentences, what actually happened), '
    '"learned" (list of durable facts or preferences worth remembering, '
    'empty if none), "open_loops" (list of unfinished tasks or promises to '
    'follow up on, empty if none), "importance" (integer 1-5). '
    "Write in English, keep Arabic phrases as-is where they matter. "
    "Every value must be strictly valid JSON - all strings double-quoted. "
    "Answer with ONLY the JSON object."
)


@dataclass(frozen=True, slots=True)
class ConsolidationResult:
    """What happened, stated plainly - for the CLI to print."""

    consolidated: bool
    reason: str


def _state_path(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "consolidate_state.json"


def _read_offset(root: Path | None) -> int:
    path = _state_path(root)
    if not path.is_file():
        return 0
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return int(loaded.get("journal_bytes", 0))
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        return 0


def _write_offset(root: Path | None, offset: int) -> None:
    path = _state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"journal_bytes": offset}), encoding="utf-8")


def _groq_keys() -> list[str]:
    """Every usable Groq key. Discovery lives in config.keys."""
    return groq_keys()


def _chat(transcript: str, api_key: str, *, temperature: float = 0.2) -> str:
    """One distillation call. Injectable seam: tests replace this module attr.

    Walks :data:`GROQ_MODELS` on a 404 - Groq retires models without notice.
    """
    last: Exception | None = None
    for model in GROQ_MODELS:
        payload = json.dumps(
            {
                "model": model,
                "messages": [
                    {"role": "system", "content": _DISTILL_INSTRUCTION},
                    {"role": "user", "content": transcript},
                ],
                "temperature": temperature,
                "response_format": {"type": "json_object"},
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            _GROQ_URL,
            data=payload,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                # Cloudflare fronts this API and rejects UA-less requests with
                # a 403 (error 1010); any honest identifier passes.
                "User-Agent": "muharraqi/0.1",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:  # model retired - try the next name
                last = exc
                continue
            raise
        content = body["choices"][0]["message"]["content"]
        if not isinstance(content, str):
            raise ValueError("unexpected response shape")
        return content
    raise RuntimeError(f"no Groq model in {GROQ_MODELS} exists any more") from last


def _parse_episode(raw: str) -> dict[str, Any]:
    """The model's JSON, tolerating code fences, validated to our shape."""
    text = raw.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    loaded = json.loads(text)
    if not isinstance(loaded, dict) or "summary" not in loaded:
        raise ValueError("distiller returned no summary")
    return {
        "summary": str(loaded.get("summary", "")).strip(),
        "learned": [str(item) for item in (loaded.get("learned") or [])],
        "open_loops": [str(item) for item in (loaded.get("open_loops") or [])],
        "importance": int(loaded.get("importance", 3)),
    }


def run(root: Path | None = None) -> ConsolidationResult:
    """Consolidate everything journalled since the last run. Never raises."""
    path = journal.journal_path(root)
    if not path.is_file():
        return ConsolidationResult(False, "no journal to consolidate")

    size = path.stat().st_size
    offset = min(_read_offset(root), size)  # a truncated journal resets cleanly
    if size - offset < _MIN_NEW_CHARS:
        return ConsolidationResult(False, "nothing new worth an episode")

    keys = _groq_keys()
    if not keys:
        return ConsolidationResult(
            False, f"no Groq key configured ({_KEYS_ENV_VAR}); journal kept raw"
        )

    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            raw = handle.read().decode("utf-8", errors="replace")
    except OSError as exc:
        return ConsolidationResult(False, f"could not read the journal: {exc}")

    lines = []
    for line in raw.splitlines():
        try:
            entry = json.loads(line)
            lines.append(f"{entry.get('speaker', '?')}: {entry.get('text', '')}")
        except (json.JSONDecodeError, AttributeError):
            continue
    transcript = "\n".join(lines)[-_MAX_TRANSCRIPT_CHARS:]
    if len(transcript) < _MIN_NEW_CHARS:
        return ConsolidationResult(False, "nothing new worth an episode")

    last_error = "no key attempted"
    for attempt, key in enumerate(keys):
        try:
            # Rising temperature per attempt: Groq's JSON mode rejects its own
            # occasional malformed generation with a 400, and retrying the same
            # sampling would likely repeat the mistake. Variation is the retry.
            warmth = min(0.2 + 0.3 * attempt, 1.0)
            episode = _parse_episode(_chat(transcript, key, temperature=warmth))
        except Exception as exc:  # noqa: BLE001 - try the next key, then report honestly
            last_error = str(exc)
            _log.warning("consolidation attempt failed: %s", exc)
            continue
        episodes.append_episode(episode, root=root)
        _write_offset(root, size)
        loops = len(episode["open_loops"])
        return ConsolidationResult(
            True, f"1 episode saved ({loops} open loop(s)): {episode['summary'][:80]}"
        )

    # The journal offset is NOT advanced: the lines stay eligible next time.
    return ConsolidationResult(False, f"distillation failed on every key: {last_error}")
