"""The learned-capability store: one folder per capability, JSON you can read.

Shared by learn_capability (writes), capability_run (executes/recites),
capability_catalog and feature_hub (list), and skill_installer (installs into
the same shape). Layout under ``data/state/capabilities/<slug>/``:

* ``capability.json`` - name, description, kind, steps, source, created;
* ``script.py`` - only for kind='script'/'skill', always compile-checked
  before it is ever saved.

Kinds are honest about what they are: ``knowledge`` is a technique that can
be recited step by step; ``script``/``skill`` actually run.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths

__all__ = ["capabilities_dir", "find", "load_all", "save"]


def capabilities_dir(root: Path | None = None) -> Path:
    return resolve_paths(root).state_dir / "capabilities"


def _slugify(name: str) -> str:
    slug = re.sub(r"[^\w]+", "_", name.strip().lower()).strip("_")
    return slug[:50] or "capability"


def save(
    name: str,
    *,
    description: str,
    kind: str,
    steps: list[str],
    source: str,
    script: str | None = None,
    root: Path | None = None,
) -> str:
    """Persist one capability; returns its slug. A name collision gets a
    numbered slug rather than an overwrite."""
    base = _slugify(name)
    folder = capabilities_dir(root)
    slug, counter = base, 2
    while (folder / slug).exists():
        slug = f"{base}_{counter}"
        counter += 1
    target = folder / slug
    target.mkdir(parents=True, exist_ok=True)

    record: dict[str, Any] = {
        "name": name.strip() or slug,
        "description": description.strip(),
        "kind": kind,
        "steps": [str(step) for step in steps if str(step).strip()],
        "source": source,
        "created": datetime.now().isoformat(timespec="seconds"),
    }
    if script and script.strip():
        compile(script, f"{slug}/script.py", "exec")  # raises before anything is saved
        (target / "script.py").write_text(script, encoding="utf-8")
        record["script"] = "script.py"
    (target / "capability.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return slug


def load_all(root: Path | None = None) -> list[dict[str, Any]]:
    """Every stored capability, oldest first, each with its ``slug``."""
    folder = capabilities_dir(root)
    if not folder.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for child in sorted(folder.iterdir()):
        manifest = child / "capability.json"
        if not manifest.is_file():
            continue
        try:
            loaded = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(loaded, dict):
            loaded["slug"] = child.name
            found.append(loaded)
    return found


def find(name: str, root: Path | None = None) -> dict[str, Any] | None:
    """Exact slug/name first, then substring - spoken names are imprecise."""
    wanted = name.strip().lower()
    everything = load_all(root)
    for capability in everything:
        if wanted in (capability["slug"], str(capability.get("name", "")).lower()):
            return capability
    for capability in everything:
        haystack = f"{capability['slug']} {capability.get('name', '')}".lower()
        if wanted in haystack:
            return capability
    return None
