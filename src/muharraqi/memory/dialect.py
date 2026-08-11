"""The living Bahraini dialect knowledge base.

Plain Markdown, appended to whenever Ahmed teaches محرقي a word, phrase, or
joke - and injected (bounded) into every prompt, so the assistant genuinely
gets more Bahraini over time.
"""

from __future__ import annotations

import threading
from datetime import datetime
from pathlib import Path

from muharraqi.config.paths import resolve_paths

__all__ = ["append_entry", "prompt_digest"]

_lock = threading.Lock()

#: How much of the knowledge base each prompt carries. The newest entries win
#: because Ahmed's latest teaching is the least likely to be internalised yet.
_DIGEST_CHARS = 2600


def _store_path(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "dialect.md"


def append_entry(text: str, *, root: Path | None = None) -> None:
    """Record one taught word/phrase/joke, dated."""
    if not text.strip():
        return
    path = _store_path(root)
    stamp = datetime.now().strftime("%Y-%m-%d")
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as store:
            store.write(f"- ({stamp}) {text.strip()}\n")


def prompt_digest(root: Path | None = None) -> str | None:
    """The newest slice of the knowledge base; ``None`` when empty."""
    path = _store_path(root)
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not text:
        return None
    if len(text) > _DIGEST_CHARS:
        text = text[-_DIGEST_CHARS:]
        cut = text.find("\n")
        if cut > 0:
            text = text[cut + 1 :]
    return (
        "[لهجتي البحرينية · MY BAHRAINI DIALECT — words Ahmed taught me; use them]\n"
        + text
        + "\n"
    )
