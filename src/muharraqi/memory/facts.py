"""Durable facts about the user: preferences, people, standing instructions.

One JSON object: ``{category: {key: {"value": ..., "ts": ...}}}``. Small on
purpose - hundreds of facts, not thousands - so the whole store is injected
into the prompt and nothing depends on retrieval guessing right.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths

__all__ = ["load_facts", "prompt_digest", "save_fact"]

_lock = threading.Lock()


def _store_path(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "memory.json"


def load_facts(root: Path | None = None) -> dict[str, dict[str, dict[str, Any]]]:
    """The whole store. A missing or corrupt file is an empty memory."""
    path = _store_path(root)
    if not path.is_file():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def save_fact(category: str, key: str, value: str, *, root: Path | None = None) -> None:
    """Write one fact. Atomic: a crash mid-write never corrupts the store."""
    path = _store_path(root)
    with _lock:
        facts = load_facts(root)
        facts.setdefault(category, {})[key] = {
            "value": value,
            "ts": datetime.now().isoformat(timespec="seconds"),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        scratch = path.with_suffix(".json.tmp")
        scratch.write_text(
            json.dumps(facts, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        scratch.replace(path)


def prompt_digest(root: Path | None = None) -> str | None:
    """The store rendered for the system prompt; ``None`` when empty."""
    facts = load_facts(root)
    if not facts:
        return None
    lines: list[str] = []
    for category in sorted(facts):
        entries = facts[category]
        if not isinstance(entries, dict) or not entries:
            continue
        lines.append(f"{category}:")
        for key in sorted(entries):
            value = entries[key].get("value") if isinstance(entries[key], dict) else None
            if value:
                lines.append(f"  - {key}: {value}")
    if not lines:
        return None
    return (
        "[WHAT YOU KNOW ABOUT THE USER — saved facts, use them naturally]\n"
        + "\n".join(lines)
        + "\n"
    )
