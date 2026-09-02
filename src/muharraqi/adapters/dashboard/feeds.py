"""What the dashboard screens show, read from Muharraqi's real state.

Every function here answers one board's poll with data that actually exists on
this machine - the failure ledger, the capability store, the Claude job
folders, the memory stores, the live source tree. Nothing is invented: a
subsystem the rebuild does not have yet answers with an honest empty (and,
where the page can show it, says why).

Deliberately disk-and-memory only: this module never imports the kernel, the
engine, or a tool slice. Live in-process state (background terminal jobs, the
tool roster, a Claude delegation) reaches the server through hub callbacks
wired by the composition root instead.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from muharraqi.config.keys import gemini_keys, groq_keys
from muharraqi.config.paths import resolve_paths
from muharraqi.memory import episodes as episode_store
from muharraqi.memory import facts as facts_store
from muharraqi.memory import journal as journal_store

__all__ = [
    "brain_status",
    "build_graph",
    "claude_activity",
    "detail",
    "last_answer",
    "live_tree",
    "megarepo",
    "radar_data",
    "save_answer",
    "selftalk_data",
    "skills_data",
    "vault_data",
]

#: A pushed answer older than this yields to the live conversation.
_ANSWER_FRESH_S = 600.0

_PACKAGE_DIR = Path(__file__).resolve().parents[2]  # src/muharraqi
_PROJECT_ROOT = _PACKAGE_DIR.parents[1]


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return default


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    items: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            loaded = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(loaded, dict):
            items.append(loaded)
    return items


# ── shared state the tools also use, read straight from disk ─────────────────


def capabilities(root: Path | None = None) -> list[dict[str, Any]]:
    """Every learned capability, as the capability store laid it out."""
    folder = resolve_paths(root).state_dir / "capabilities"
    if not folder.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for child in sorted(folder.iterdir()):
        record = _read_json(child / "capability.json", None)
        if isinstance(record, dict):
            record["slug"] = child.name
            found.append(record)
    return found


def integrated_features() -> list[str]:
    """Tool slices that came from integrated repositories (``ext_*``)."""
    tools_dir = _PACKAGE_DIR / "tools"
    if not tools_dir.is_dir():
        return []
    return sorted(
        child.name
        for child in tools_dir.iterdir()
        if child.is_dir() and child.name.startswith("ext_") and (child / "tool.py").is_file()
    )


def _claude_jobs(root: Path | None = None) -> list[dict[str, Any]]:
    """Every delegation job folder, oldest first: id, summary, running."""
    folder = resolve_paths(root).state_dir / "claude_jobs"
    if not folder.is_dir():
        return []
    jobs: list[dict[str, Any]] = []
    for child in sorted(folder.iterdir()):
        if not child.is_dir():
            continue
        result = child / "result.txt"
        summary = ""
        if result.is_file():
            try:
                raw = result.read_bytes()
                for encoding in ("utf-8-sig", "utf-16", "utf-8"):
                    try:
                        text = raw.decode(encoding)
                        break
                    except UnicodeError:
                        continue
                else:
                    text = raw.decode("utf-8", errors="replace")
                for line in text.splitlines():
                    if line.strip().upper().startswith("SUMMARY:"):
                        summary = line.strip()[len("SUMMARY:") :].strip()
                        break
                summary = summary or text.strip()[:200]
            except OSError:
                summary = ""
        age_s = 0.0
        try:
            modified = datetime.fromtimestamp(child.stat().st_mtime)
            stamp = modified.isoformat(timespec="seconds")
            age_s = (datetime.now() - modified).total_seconds()
        except OSError:
            stamp = ""
        # No result and older than the job timeout: that terminal is gone.
        # Calling it 'running' forever would be a lie the boards repeat.
        running = not result.is_file() and age_s < 45 * 60
        if not result.is_file() and not running:
            summary = "no result was recorded for this job"
        jobs.append(
            {
                "id": child.name,
                "t": stamp,
                "summary": summary,
                "running": running,
            }
        )
    return jobs


# ── the boards ───────────────────────────────────────────────────────────────


def selftalk_data(root: Path | None = None) -> dict[str, Any]:
    """The 'inner life' feed: real events only, each labelled by its source.

    Errors come from the failure ledger, tasks and fixes from the Claude job
    folders, lessons from the distilled episodes. There is no fabricated
    monologue: an uneventful system shows an honest short list.
    """
    monologue: list[dict[str, Any]] = []
    state = resolve_paths(root).state_dir

    for entry in _read_jsonl(state / "failures.jsonl")[-12:]:
        monologue.append(
            {
                "t": str(entry.get("ts", "")),
                "src": "failure ledger",
                "kind": "errors",
                "text": f"{entry.get('what', '?')} — {entry.get('why', '')}".strip(" —"),
            }
        )
    for job in _claude_jobs(root)[-10:]:
        if job["running"]:
            monologue.append(
                {
                    "t": job["t"],
                    "src": "claude code",
                    "kind": "tasks",
                    "text": f"delegation {job['id']} is still running in its terminal",
                }
            )
        else:
            monologue.append(
                {
                    "t": job["t"],
                    "src": "claude code",
                    "kind": "fixes",
                    "text": job["summary"] or f"delegation {job['id']} finished",
                }
            )
    try:
        for episode in episode_store.recent_episodes(6, root=root):
            monologue.append(
                {
                    "t": str(episode.get("ts", episode.get("date", ""))),
                    "src": "episodes",
                    "kind": "lessons",
                    "text": str(
                        episode.get("summary", episode.get("text", ""))
                    )[:200],
                }
            )
    except Exception:  # noqa: BLE001 - one broken store must not empty the feed
        pass

    monologue = [m for m in monologue if m["text"]]
    monologue.sort(key=lambda m: m.get("t", ""))

    counts: dict[str, int] = {
        "files": sum(1 for _ in _PACKAGE_DIR.rglob("*.py")),
        "integrated": len(integrated_features()),
        "capabilities": len(capabilities(root)),
    }
    return {"monologue": monologue[-40:], "counts": counts}


def skills_data(root: Path | None = None) -> dict[str, Any]:
    """Learned capabilities plus integrated repo features - the growth view."""
    learned = [
        {
            "name": str(record.get("name", record.get("slug", ""))),
            "category": str(record.get("kind", "learned")),
            "summary": str(record.get("description", ""))[:120],
            "source": str(record.get("source", ""))[:80],
        }
        for record in capabilities(root)
    ][:80]
    integrated = integrated_features()
    return {
        "learned": learned,
        "integrated": integrated,
        "counts": {"learned": len(learned), "integrated": len(integrated)},
    }


def megarepo(root: Path | None = None) -> dict[str, Any]:
    """The unified capability index: everything learned or integrated, by kind."""
    by_kind: dict[str, int] = {}
    merged: dict[str, dict[str, Any]] = {}
    for record in capabilities(root):
        kind = str(record.get("kind", "learned"))
        by_kind[kind] = by_kind.get(kind, 0) + 1
        merged[str(record.get("slug", record.get("name", "?")))] = {
            "kind": kind,
            "summary": str(record.get("description", ""))[:120],
        }
    for name in integrated_features():
        by_kind["integrated"] = by_kind.get("integrated", 0) + 1
        merged[name] = {"kind": "integrated", "summary": "integrated repo feature"}
    return {"unified_count": len(merged), "by_kind": by_kind, "capabilities": merged}


def vault_data(root: Path | None = None) -> dict[str, Any]:
    """The self-model snapshot the vault board renders."""
    stored = capabilities(root)
    shaped = [
        {
            "name": str(record.get("name", record.get("slug", ""))),
            "category": str(record.get("kind", "learned")),
            "summary": str(record.get("description", ""))[:140],
            "source": str(record.get("source", ""))[:80],
            "added": str(record.get("created", "")),
            "verified": bool(record.get("verified", False)),
        }
        for record in stored
    ]
    lessons: list[str] = []
    try:
        for episode in episode_store.recent_episodes(14, root=root):
            summary = str(episode.get("summary", episode.get("text", ""))).strip()
            if summary:
                lessons.append(summary[:160])
    except Exception:  # noqa: BLE001 - a broken store shows as an empty panel
        pass
    # Muharraqi has no brain-bridge; the panel shows empty streets, honestly.
    bridge: dict[str, Any] = {"channels": {}, "recent": {}}
    return {
        "capabilities": shaped,
        "integrated": integrated_features(),
        "lessons": lessons,
        "bridge": bridge,
        "counts": {
            "capabilities": len(shaped),
            "verified": sum(1 for c in shaped if c["verified"]),
            "integrated": len(integrated_features()),
            "lessons": len(lessons),
            "streets": 0,
        },
    }


def claude_activity(root: Path | None = None) -> dict[str, Any]:
    """What the delegated Claude terminals did, read from the job folders."""
    jobs = _claude_jobs(root)
    running = sum(1 for job in jobs if job["running"])
    activity = [
        {
            "t": job["t"],
            "text": (
                f"{job['id']}: still running"
                if job["running"]
                else f"{job['id']}: {job['summary'] or 'finished'}"
            ),
        }
        for job in jobs[-20:]
    ]
    if jobs:
        status = f"{len(jobs)} delegation(s) on record, {running} running"
    else:
        status = "no Claude delegations yet"
    return {"status": status, "activity": activity}


def brain_status(root: Path | None = None) -> dict[str, Any]:
    """Which text provider answered last, plus the key pool's shape."""
    recorded = _read_json(resolve_paths(root).state_dir / "api_status.json", {})
    provider = str(recorded.get("provider", "")) if isinstance(recorded, dict) else ""
    icons = {"gemini": "☁️", "groq": "⚡"}
    gemini, groq = len(gemini_keys()), len(groq_keys())
    return {
        "status": provider or "idle",
        "last_icon": icons.get(provider, "·"),
        "pool": f"{gemini} Gemini + {groq} Groq key(s)",
        "wins": {},
    }


# ── the fullscreen answer ────────────────────────────────────────────────────


def _answer_path(root: Path | None) -> Path:
    return resolve_paths(root).state_dir / "last_answer.json"


def save_answer(text: str, *, kind: str = "answer", root: Path | None = None) -> dict[str, Any]:
    record = {
        "text": text[:8000],
        "kind": kind,
        "ts": datetime.now().isoformat(timespec="seconds"),
    }
    path = _answer_path(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return record


def last_answer(root: Path | None = None) -> dict[str, Any]:
    """A fresh pushed answer wins; otherwise the latest real spoken reply."""
    pushed = _read_json(_answer_path(root), {})
    if isinstance(pushed, dict) and pushed.get("text"):
        try:
            age = datetime.now() - datetime.fromisoformat(str(pushed.get("ts", "")))
            if timedelta(0) <= age <= timedelta(seconds=_ANSWER_FRESH_S):
                return pushed
        except ValueError:
            pass
    for entry in reversed(journal_store.tail_entries(root)):
        if entry.get("speaker") == "muharraqi":
            return {
                "text": str(entry.get("text", ""))[:8000],
                "kind": "reply",
                "ts": str(entry.get("ts", "")),
            }
    if isinstance(pushed, dict) and pushed.get("text"):
        return pushed
    return {"text": "", "kind": "", "ts": ""}


# ── the knowledge graph ──────────────────────────────────────────────────────


def build_graph(
    tool_names: tuple[str, ...] = (), root: Path | None = None
) -> dict[str, Any]:
    """Muharraqi's real mind as nodes and edges: tools, facts, notes, skills."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add_node(nid: str, label: str, group: str, size: int = 6) -> str:
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "label": label[:40], "group": group, "size": size})
        return nid

    def add_edge(a: str, b: str) -> None:
        if a in seen and b in seen and a != b:
            edges.append({"s": a, "t": b})

    add_node("muharraqi", "محرقي", "master", 22)
    add_node("kernel", "Kernel · Live Voice", "brain1", 16)
    add_node("memory", "Memory · Second Mind", "brain2", 16)
    add_edge("muharraqi", "kernel")
    add_edge("muharraqi", "memory")
    add_edge("kernel", "memory")

    for name in tool_names or _fallback_tool_names():
        add_node(f"tool:{name}", name, "tool", 8)
        add_edge("muharraqi", f"tool:{name}")

    category_hubs: dict[str, str] = {}
    for record in capabilities(root):
        category = str(record.get("kind", "learned")).strip() or "learned"
        hub_id = f"cat:{category}"
        if category not in category_hubs:
            category_hubs[category] = add_node(hub_id, category, "category", 11)
            add_edge("memory", hub_id)
        nid = add_node(
            f"cap:{record.get('slug', record.get('name', '?'))}",
            str(record.get("name", "?")),
            "capability",
            7,
        )
        add_edge(hub_id, nid)

    index = _read_json(resolve_paths(root).state_dir / "second_mind" / "index.json", {})
    if isinstance(index, dict):
        for slug, meta in list(index.items())[:60]:
            if not isinstance(meta, dict):
                continue
            nid = add_node(f"note:{slug}", str(meta.get("title", slug)), "note", 7)
            add_edge("memory", nid)
            for keyword in (meta.get("keywords") or [])[:4]:
                kid = add_node(f"kw:{keyword}", str(keyword), "category", 5)
                add_edge(nid, kid)

    try:
        stored = facts_store.load_facts(root)
    except Exception:  # noqa: BLE001 - a broken store means a sparser graph, not no graph
        stored = {}
    for category, items in stored.items():
        hub_id = add_node(f"mcat:{category}", str(category), "category", 10)
        add_edge("muharraqi", hub_id)
        if isinstance(items, dict):
            for key in list(items.keys())[:12]:
                nid = add_node(f"mem:{category}:{key}", str(key), "memory", 6)
                add_edge(hub_id, nid)

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {"nodes": len(nodes), "edges": len(edges)},
    }


def _fallback_tool_names() -> tuple[str, ...]:
    """Tool folders on disk, for when no live roster was wired."""
    tools_dir = _PACKAGE_DIR / "tools"
    if not tools_dir.is_dir():
        return ()
    return tuple(
        sorted(
            child.name
            for child in tools_dir.iterdir()
            if child.is_dir() and (child / "tool.py").is_file()
        )
    )


# ── the live source tree (the /network brain) ────────────────────────────────

_TREE_SKIP = {
    ".git", "__pycache__", ".venv", "venv", "node_modules",
    ".mypy_cache", ".ruff_cache", "data", ".claude", "muharraqi.egg-info",
}
_TREE_EXTENSIONS = (
    ".py", ".md", ".json", ".html", ".txt", ".js", ".css", ".toml", ".yaml", ".yml",
)
_TREE_MAX_CHILDREN = 60


def _count_lines(path: Path) -> int:
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def live_tree(root: Path | None = None) -> dict[str, Any]:
    """The real codebase as the network page's PROJECT_TREE schema."""
    total = {"n": 0}

    def walk(directory: Path, depth: int, max_depth: int) -> dict[str, Any]:
        children: dict[str, Any] = {}
        try:
            entries = sorted(
                directory.iterdir(), key=lambda p: (p.is_file(), p.name.lower())
            )
        except OSError:
            return children
        shown = 0
        for entry in entries:
            if entry.name.startswith((".", "__")) or entry.name in _TREE_SKIP:
                continue
            if shown >= _TREE_MAX_CHILDREN:
                children[f"+{len(entries) - shown} more…"] = {"type": "file", "lines": 0}
                break
            if entry.is_dir():
                if depth >= max_depth:
                    continue
                sub = walk(entry, depth + 1, max_depth)
                if sub:
                    children[entry.name + "/"] = {"type": "dir", "children": sub}
                    shown += 1
            elif entry.suffix.lower() in _TREE_EXTENSIONS:
                children[entry.name] = {"type": "file", "lines": _count_lines(entry)}
                total["n"] += 1
                shown += 1
        return children

    tree: dict[str, Any] = {}
    for name in ("core", "kernel", "tools", "adapters", "memory", "config", "app"):
        base = _PACKAGE_DIR / name
        if base.is_dir():
            sub = walk(base, 1, 8)
            if sub:
                tree[name + "/"] = {"type": "dir", "children": sub}

    # What Muharraqi LEARNED grows the network beyond the code on disk.
    learned = {
        str(record.get("name", record.get("slug", "capability")))[:48]: {
            "type": "file",
            "lines": len(record.get("steps", []) or []),
            "desc": str(record.get("description", ""))[:140],
        }
        for record in capabilities(root)[:_TREE_MAX_CHILDREN]
    }
    if learned:
        tree.setdefault("memory/", {"type": "dir", "children": {}})
        tree["memory/"]["children"]["capabilities/"] = {
            "type": "dir",
            "children": learned,
        }

    for name in ("pyproject.toml", "README.md"):
        candidate = _PROJECT_ROOT / name
        if candidate.is_file():
            tree[name] = {"type": "file", "lines": _count_lines(candidate)}
            total["n"] += 1
    return {"tree": tree, "files": total["n"]}


# ── things Muharraqi does not have, said plainly ─────────────────────────────


def radar_data() -> dict[str, Any]:
    """The spatial-radar service was not rebuilt; the HUD gets the truth."""
    return {
        "ok": False,
        "error": (
            "The spatial radar service is not built in this rebuild yet - "
            "no scan ran and nothing below is measured."
        ),
        "devices": {"devices": [], "count": 0},
    }


def detail(
    kind: str, ident: str, root: Path | None = None
) -> dict[str, Any]:
    """The hub's detail modal for one skill, repo feature, or failure."""
    kind = kind.strip().lower()
    if kind == "skill":
        for record in capabilities(root):
            if ident in (record.get("slug"), record.get("name")):
                return {
                    "type": "skill",
                    "title": str(record.get("name", ident)),
                    "fields": {
                        "الفئة / category": str(record.get("kind", "")),
                        "الملخّص / summary": str(record.get("description", "")),
                        "الخطوات / steps": " → ".join(record.get("steps", []) or []),
                        "المصدر / source": str(record.get("source", "")),
                        "أُضيف / added": str(record.get("created", "")),
                    },
                }
        return {"type": "skill", "title": ident, "fields": {"note": "not found"}}
    if kind == "repo":
        if ident in integrated_features():
            return {
                "type": "repo",
                "title": ident,
                "fields": {
                    "الوصف / description": "an integrated repository, wired in as a tool slice",
                    "المسار / path": f"src/muharraqi/tools/{ident}/",
                    "الحالة / status": "مدموج ويعمل / integrated & callable",
                },
            }
        return {"type": "repo", "title": ident, "fields": {"note": "not found"}}
    if kind == "failure":
        state = resolve_paths(root).state_dir
        for entry in _read_jsonl(state / "failures.jsonl"):
            what = str(entry.get("what", ""))
            if what[:40] == ident[:40]:
                return {
                    "type": "failure",
                    "title": what[:60],
                    "fields": {
                        "ماذا / what": what,
                        "السبب / reason": str(entry.get("why", "")),
                        "الوقت / time": str(entry.get("ts", "")),
                    },
                }
        return {"type": "failure", "title": ident, "fields": {"note": "not found"}}
    return {"error": "unknown type", "fields": {}}
