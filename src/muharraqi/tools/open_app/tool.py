"""Open an application on this Windows machine.

Resolution order: known alias, executable on PATH, then a fuzzy search of the
Start Menu shortcuts - which is how a human finds an app whose executable name
they do not know ('photoshop' -> 'Adobe Photoshop 2024.lnk').
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: Injectable seam so tests never launch real applications.
_start = os.startfile

#: Spoken names -> what Windows actually launches.
_ALIASES = {
    "notepad": "notepad",
    "calculator": "calc",
    "calc": "calc",
    "paint": "mspaint",
    "chrome": "chrome",
    "google chrome": "chrome",
    "edge": "msedge",
    "firefox": "firefox",
    "word": "winword",
    "excel": "excel",
    "powerpoint": "powerpnt",
    "cmd": "cmd",
    "command prompt": "cmd",
    "powershell": "powershell",
    "terminal": "wt",
    "explorer": "explorer",
    "file explorer": "explorer",
    "files": "explorer",
    "task manager": "taskmgr",
    "settings": "ms-settings:",
    "control panel": "control",
    "vscode": "code",
    "vs code": "code",
    "code": "code",
}


def _start_menu_dirs() -> list[Path]:
    roots = []
    program_data = os.environ.get("PROGRAMDATA")
    if program_data:
        roots.append(Path(program_data) / "Microsoft/Windows/Start Menu/Programs")
    appdata = os.environ.get("APPDATA")
    if appdata:
        roots.append(Path(appdata) / "Microsoft/Windows/Start Menu/Programs")
    return [root for root in roots if root.is_dir()]


def _find_shortcut(name: str) -> Path | None:
    """The shortcut whose filename best matches the spoken name."""
    wanted = name.lower()
    best: tuple[int, Path] | None = None
    for root in _start_menu_dirs():
        for shortcut in root.rglob("*.lnk"):
            stem = shortcut.stem.lower()
            if wanted == stem:
                return shortcut
            if wanted in stem:
                # Shorter stems are closer matches: 'Word' beats 'Word 2016 Tools'.
                score = len(stem)
                if best is None or score < best[0]:
                    best = (score, shortcut)
    return best[1] if best else None


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "name": {
            "type": "STRING",
            "description": "The application to open, as the user said it, in English.",
        },
    },
    "required": ["name"],
}


@tool(
    name="open_app",
    description=(
        "Open a Windows desktop application on this computer by name: Notepad, Chrome, Word, "
        "Calculator, VS Code, Settings, or any installed program. Use whenever "
        "the user asks to open, launch, or start a desktop program. Never use this "
        "for a phone, Android device, or emulator; use android_control there."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def open_app(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    name = str(arguments.get("name") or "").strip()
    if not name:
        return ToolResult.failure("No application name was given.")

    candidates: list[str] = []
    alias = _ALIASES.get(name.lower())
    if alias:
        candidates.append(alias)
    candidates.append(name)
    located = shutil.which(name)
    if located:
        candidates.append(located)

    for candidate in candidates:
        try:
            _start(candidate)
            return ToolResult.ok(f"Opened {name}.")
        except OSError:
            continue

    shortcut = _find_shortcut(name)
    if shortcut is not None:
        try:
            _start(str(shortcut))
            return ToolResult.ok(f"Opened {shortcut.stem}.")
        except OSError as exc:
            return ToolResult.failure(f"Found {shortcut.stem} but it failed to start: {exc}")

    return ToolResult.failure(
        f"Could not find an application called {name!r} - not a known alias, "
        "not on PATH, and no Start Menu shortcut matches."
    )
