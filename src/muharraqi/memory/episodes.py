"""Distilled sessions: what happened, what was learned, what is unfinished.

The consolidator writes one episode per session; the prompt injects the
recent ones plus every open loop it can see. Open loops are the point: an
assistant that follows up on unfinished business feels alive in a way stored
transcripts never do.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths

__all__ = ["append_episode", "prompt_digest", "recent_episodes"]

_lock = threading.Lock()

#: How many episodes the prompt carries, and how many are scanned for loops.
_PROMPT_EPISODES = 3
_LOOP_SCAN_EPISODES = 5


def _store_path(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "episodes.jsonl"


def append_episode(episode: dict[str, Any], *, root: Path | None = None) -> None:
    entry = {"ts": datetime.now().isoformat(timespec="seconds"), **episode}
    path = _store_path(root)
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as store:
            store.write(json.dumps(entry, ensure_ascii=False) + "\n")


def recent_episodes(limit: int, *, root: Path | None = None) -> list[dict[str, Any]]:
    """The newest ``limit`` episodes, oldest first."""
    path = _store_path(root)
    if not path.is_file():
        return []
    episodes: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                loaded = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(loaded, dict):
                episodes.append(loaded)
    except OSError:
        return []
    return episodes[-limit:]


def prompt_digest(root: Path | None = None) -> str | None:
    """Recent episodes plus open loops, for the prompt; ``None`` when empty."""
    episodes = recent_episodes(_LOOP_SCAN_EPISODES, root=root)
    if not episodes:
        return None

    lines = ["[WHAT YOU REMEMBER — distilled from past sessions]"]
    for episode in episodes[-_PROMPT_EPISODES:]:
        date = str(episode.get("ts", ""))[:10]
        summary = str(episode.get("summary", "")).strip()
        if summary:
            lines.append(f"- {date}: {summary}")
        for lesson in episode.get("learned") or []:
            lines.append(f"  learned: {lesson}")

    loops = [
        str(loop).strip()
        for episode in episodes
        for loop in (episode.get("open_loops") or [])
        if str(loop).strip()
    ]
    if loops:
        lines.append("[OPEN LOOPS — unfinished business; follow up when natural]")
        lines.extend(f"- {loop}" for loop in dict.fromkeys(loops))  # de-duplicated

    if len(lines) == 1:
        return None
    return "\n".join(lines) + "\n"
