"""The second mind: a local knowledge vault of linked notes.

Ported from the previous project's ``memory/second_mind.py``. The user feeds it
text ("ingest"), it stores one Markdown note per source with extracted
keywords, and "recall" finds the most relevant notes for a question later.
It is entirely local - no model, no network - so it works offline and its
answers are exactly what was put in, never an invention.

Durability rules carried over from the original:

* the index is written atomically with a ``.bak`` of the previous good copy,
  so a crash mid-write can never truncate it;
* an unreadable index is REBUILT from the notes on disk instead of silently
  starting empty - notes can never be orphaned;
* re-ingesting the same origin updates its note in place; a different source
  with a colliding title gets a suffixed slug, never an overwrite.

Arabic and English are normalised the same way ("كاميرا" finds "الكاميرا"),
because the owner speaks both mid-sentence.
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
import unicodedata
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths

__all__ = ["ingest", "recall", "status"]

_lock = threading.RLock()

_MAX_BODY_CHARS = 60_000  # one note never grows past this; the rest is dropped
_KEYWORD_COUNT = 12
_SNIPPET_CHARS = 220

_TASHKEEL = re.compile(r"[ً-ْٰـ]")
_WORD_RE = re.compile(r"[\w؀-ۿ]{2,}")

#: Arabic clitics that glue onto the front of a word: the definite article,
#: the conjunctions و/ف and the prepositions ب/ك/ل, alone or with the article.
_AR_PREFIXES = ("وال", "فال", "بال", "كال", "لال", "ال", "و", "ف", "ب", "ك", "ل")

_STOP_WORDS = (
    "the a an and or of to in on for with is are was were be been this that it "
    "as at by from he she they you i we our your his her their its not no yes "
    "من في على عن الى الي هذا هذه هو هي انا انت نحن مع او و ما لا نعم كان يكون"
)
_STOP = set(_STOP_WORDS.split())


def _vault_dir(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "second_mind"


def _notes_dir(root: Path | None) -> Path:
    return _vault_dir(root) / "notes"


def _index_path(root: Path | None) -> Path:
    return _vault_dir(root) / "index.json"


# ── text normalisation (Arabic + English) ────────────────────────────────────


def _norm(word: str) -> str:
    """Canonical fold of one token: case, tashkeel and letter-shape variants."""
    w = unicodedata.normalize("NFKC", word).lower()
    w = _TASHKEEL.sub("", w)
    return (
        w.replace("أ", "ا")
        .replace("إ", "ا")
        .replace("آ", "ا")
        .replace("ة", "ه")
        .replace("ى", "ي")
        .replace("ؤ", "و")
        .replace("ئ", "ي")
    )


def _variants(word: str) -> set[str]:
    """All forms a token could be written as: itself plus prefix-stripped ones.

    Both sides of a match expand, so «والكاميرا» and «كاميرا» intersect.
    """
    base = _norm(word)
    forms = {base}
    for prefix in _AR_PREFIXES:
        if base.startswith(prefix) and len(base) - len(prefix) >= 2:
            forms.add(base[len(prefix) :])
    return forms


def _tokens(text: str) -> list[str]:
    return [t for t in _WORD_RE.findall(text) if _norm(t) not in _STOP]


def _keywords(text: str) -> list[str]:
    counts = Counter(_norm(t) for t in _tokens(text))
    return [word for word, _ in counts.most_common(_KEYWORD_COUNT)]


def _slugify(title: str) -> str:
    slug = re.sub(r"[^\w؀-ۿ]+", "-", title.strip().lower()).strip("-")
    return slug[:60] or "note"


# ── the index ─────────────────────────────────────────────────────────────────


def _load_index(root: Path | None) -> dict[str, dict[str, Any]]:
    """The index, rebuilt from the notes on disk when unreadable."""
    path = _index_path(root)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return loaded
    except (OSError, json.JSONDecodeError):
        pass
    # Rebuild: notes are the truth, the index only an accelerator.
    rebuilt: dict[str, dict[str, Any]] = {}
    notes = _notes_dir(root)
    if notes.is_dir():
        for note in notes.glob("*.md"):
            try:
                body = note.read_text(encoding="utf-8")
            except OSError:
                continue
            title = body.splitlines()[0].lstrip("# ").strip() if body else note.stem
            rebuilt[note.stem] = {
                "title": title or note.stem,
                "keywords": _keywords(body),
                "added": datetime.now().isoformat(timespec="seconds"),
                "chars": len(body),
                "origin": "",
            }
    return rebuilt


def _save_index(index: dict[str, dict[str, Any]], root: Path | None) -> None:
    """Atomic write, keeping the previous good copy as ``.bak``."""
    path = _index_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        with contextlib.suppress(OSError):
            path.replace(path.with_suffix(".json.bak"))
    scratch = path.with_suffix(".json.tmp")
    scratch.write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    scratch.replace(path)


# ── the public API ────────────────────────────────────────────────────────────


def ingest(
    text: str,
    *,
    title: str | None = None,
    origin: str = "",
    root: Path | None = None,
) -> str:
    """Store one piece of knowledge as a note; returns its slug.

    The same ``origin`` updates its existing note in place. A different
    source whose title collides gets its own suffixed slug.
    """
    body = (text or "").strip()[:_MAX_BODY_CHARS]
    if not body:
        raise ValueError("nothing to ingest: the text is empty")
    heading = (title or "").strip() or body.splitlines()[0][:60]

    with _lock:
        index = _load_index(root)
        slug = _slugify(heading)
        if origin:
            for existing_slug, entry in index.items():
                if entry.get("origin") == origin:
                    slug = existing_slug
                    break
        if slug in index and origin and index[slug].get("origin") not in ("", origin):
            base = slug
            counter = 2
            while slug in index:
                slug = f"{base}-{counter}"
                counter += 1

        notes = _notes_dir(root)
        notes.mkdir(parents=True, exist_ok=True)
        (notes / f"{slug}.md").write_text(f"# {heading}\n\n{body}\n", encoding="utf-8")
        index[slug] = {
            "title": heading,
            "keywords": _keywords(f"{heading}\n{body}"),
            "added": datetime.now().isoformat(timespec="seconds"),
            "chars": len(body),
            "origin": origin,
        }
        _save_index(index, root)
    return slug


def recall(query: str, *, limit: int = 3, root: Path | None = None) -> list[dict[str, Any]]:
    """The notes most relevant to a question, best first.

    Searches full note bodies, not just the index keywords, so a fact
    mentioned once inside a long note is still findable.
    """
    wanted = [_variants(t) for t in _tokens(query)]
    if not wanted:
        return []

    scored: list[tuple[int, str, str, str]] = []
    with _lock:
        index = _load_index(root)
        for slug, entry in index.items():
            note = _notes_dir(root) / f"{slug}.md"
            try:
                body = note.read_text(encoding="utf-8")
            except OSError:
                continue
            counts: Counter[str] = Counter()
            for token in _WORD_RE.findall(body):
                counts.update(_variants(token))
            score = 0
            first_hit = ""
            for variants in wanted:
                hits = sum(counts.get(form, 0) for form in variants)
                if hits:
                    score += 2 + min(hits, 5)
                    if not first_hit:
                        first_hit = next(iter(variants))
            if score:
                scored.append((score, slug, str(entry.get("title", slug)), body))

    scored.sort(key=lambda item: item[0], reverse=True)
    results: list[dict[str, Any]] = []
    for score, slug, title, body in scored[: max(1, limit)]:
        snippet = _snippet(body, wanted)
        results.append({"slug": slug, "title": title, "score": score, "snippet": snippet})
    return results


def _snippet(body: str, wanted: list[set[str]]) -> str:
    """A window of the note around the first matched word."""
    flat = {form for variants in wanted for form in variants}
    for match in _WORD_RE.finditer(body):
        if _variants(match.group()) & flat:
            start = max(0, match.start() - _SNIPPET_CHARS // 2)
            return body[start : start + _SNIPPET_CHARS].strip()
    return body[:_SNIPPET_CHARS].strip()


def status(root: Path | None = None) -> dict[str, Any]:
    """How much the vault holds."""
    with _lock:
        index = _load_index(root)
        return {
            "notes": len(index),
            "chars": sum(int(entry.get("chars", 0)) for entry in index.values()),
            "titles": sorted(str(entry.get("title", slug)) for slug, entry in index.items())[:10],
        }
