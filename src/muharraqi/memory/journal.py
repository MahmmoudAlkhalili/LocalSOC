"""The conversation journal: every line, appended as it is spoken.

This is THE continuity store. Gemini Live sessions are stateless and this
process restarts; the journal tail injected on connect is what makes a
restart tomorrow continue today's conversation instead of meeting a stranger.

Append-only JSONL. Reads use a bounded tail (the last ~64 KB) so a journal
that has grown for months never slows a reconnect.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths

__all__ = ["append_line", "is_narration", "journal_path", "recent_context", "tail_entries"]

_lock = threading.Lock()

#: How much of the file's end is scanned when building the tail. Bounded so
#: read cost never grows with journal age.
_TAIL_BYTES = 64 * 1024


def journal_path(root: Path | None = None) -> Path:
    return resolve_paths(root).state_dir / "journal.jsonl"


def is_narration(text: str) -> bool:
    """A line that is the assistant narrating its own plan, not conversation.

    Seen live: the audio model has no private channel, so a "silent plan" it
    was told to form came out as speech - and once journalled, the injected
    tail taught it to keep doing so. Such lines are memory poison: never
    written, and never read back even if one slipped in.
    """
    stripped = text.lstrip()
    if stripped.startswith("🧠"):
        return True
    lowered = stripped.lower()
    return lowered.startswith("silent plan") or "silent plan:" in lowered[:40]


def append_line(speaker: str, text: str, *, root: Path | None = None) -> None:
    """Record one conversation line. Never raises: a failing disk must not
    reach the audio path (the caller is a presenter)."""
    if not text.strip():
        return
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "speaker": speaker,
        "text": text.strip(),
    }
    path = journal_path(root)
    try:
        with _lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as journal:
                journal.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def tail_entries(root: Path | None = None, *, max_bytes: int = _TAIL_BYTES) -> list[dict[str, Any]]:
    """The newest entries, oldest first, from a bounded read of the file end."""
    path = journal_path(root)
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                handle.readline()  # drop the partial line the seek landed in
            raw = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return []

    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            loaded = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(loaded, dict) and loaded.get("text"):
            if is_narration(str(loaded["text"])):
                continue  # never let a leaked plan teach the next session to leak
            entries.append(loaded)
    return entries


def recent_context(max_chars: int = 8000, *, root: Path | None = None) -> str | None:
    """The newest conversation, formatted for the prompt; ``None`` when empty.

    Trimmed from the FRONT so the freshest lines always survive the budget.
    """
    entries = tail_entries(root)
    if not entries:
        return None

    lines = []
    for entry in entries:
        stamp = str(entry.get("ts", ""))[:16].replace("T", " ")
        lines.append(f"[{stamp}] {entry.get('speaker', '?')}: {entry.get('text', '')}")
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[-max_chars:]
        cut = text.find("\n")
        if cut > 0:
            text = text[cut + 1 :]  # drop the partial first line
    return (
        "[RECENT CONVERSATION — across restarts and reconnects; continue it, "
        "never greet as a stranger]\n" + text + "\n"
    )
