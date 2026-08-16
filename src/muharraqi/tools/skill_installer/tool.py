"""Install a ``.skill`` bundle - a packaged capability someone prepared.

A ``.skill`` file is a zip holding ``skill.json`` (name, description,
optional steps, optional ``entry`` naming a Python file in the same zip)
plus that entry file. Installation validates everything BEFORE anything is
saved: the manifest must parse and carry a name, and the entry script must
compile - a bundle that lies about itself is refused whole.

Nothing is blindly extracted: members are read from inside the archive, so
a zip crafted with hostile paths cannot write outside the capability store.
Installed skills land in the same store as learned capabilities and run
through ``capability_run``.
"""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import capability_store
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "path": {"type": "STRING", "description": "The .skill file to install."},
    },
    "required": ["path"],
}


@tool(
    name="skill_installer",
    description=(
        "Install a .skill bundle (a zip with skill.json and optionally a "
        "Python entry script) as a capability. Everything is validated before "
        "install: bad manifests and non-compiling scripts are refused whole. "
        "Installed skills run via capability_run and appear in "
        "capability_catalog."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def skill_installer(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    spoken = str(arguments.get("path") or "").strip()
    if not spoken:
        return ToolResult.failure("Which bundle? I need the path to a .skill file.")
    path = Path(spoken).expanduser()
    if not path.is_file():
        return ToolResult.failure(f"There is no file at {path}.")
    if path.suffix.lower() not in (".skill", ".zip"):
        return ToolResult.failure(f"{path.name} is not a .skill bundle.")

    try:
        with zipfile.ZipFile(path) as bundle:
            names = bundle.namelist()
            if "skill.json" not in names:
                return ToolResult.failure(
                    f"{path.name} has no skill.json manifest - refused."
                )
            try:
                manifest = json.loads(bundle.read("skill.json").decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return ToolResult.failure(
                    f"The manifest in {path.name} is not valid JSON - refused."
                )
            if not isinstance(manifest, dict) or not str(manifest.get("name", "")).strip():
                return ToolResult.failure(
                    f"The manifest in {path.name} has no name - refused."
                )

            script: str | None = None
            entry = str(manifest.get("entry", "")).strip()
            if entry:
                # Read from inside the archive - never extract member paths.
                if entry not in names:
                    return ToolResult.failure(
                        f"The manifest names entry {entry!r} but the bundle "
                        "does not contain it - refused."
                    )
                script = bundle.read(entry).decode("utf-8", errors="replace")
    except zipfile.BadZipFile:
        return ToolResult.failure(f"{path.name} is not a readable zip archive.")

    steps = [str(step) for step in (manifest.get("steps") or [])]
    try:
        slug = capability_store.save(
            str(manifest["name"]),
            description=str(manifest.get("description", "")).strip(),
            kind="skill" if script else "knowledge",
            steps=steps,
            source=f"skill bundle {path.name}",
            script=script,
        )
    except SyntaxError as exc:
        return ToolResult.failure(
            f"The entry script in {path.name} does not compile (line "
            f"{exc.lineno}: {exc.msg}) - the whole bundle was refused."
        )

    if script:
        return ToolResult.ok(
            f"Installed {slug!r} from {path.name} - runnable via capability_run."
        )
    return ToolResult.ok(
        f"Installed {slug!r} from {path.name} as knowledge "
        f"({len(steps)} step(s)) - no entry script in the bundle."
    )
