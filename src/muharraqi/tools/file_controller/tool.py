"""Manage files and folders: list, read, write, create, move, copy, delete.

Destructive actions (delete, and move/copy/write that would overwrite) require
``confirm=true``. Without it the tool reports exactly what WOULD happen and
asks - so the model narrates the consequence and waits for the user, rather
than a voice command silently deleting the wrong thing.
"""

from __future__ import annotations

import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_READ_LIMIT = 4000
_LIST_LIMIT = 60


def _resolve(raw: str) -> Path:
    return Path(raw).expanduser()


def _needs_confirm(arguments: Mapping[str, Any]) -> bool:
    return bool(arguments.get("confirm"))


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "list, read, write, create_dir, delete, move, copy, or rename.",
        },
        "path": {"type": "STRING", "description": "The file or folder to act on."},
        "destination": {"type": "STRING", "description": "Target path for move/copy/rename."},
        "content": {"type": "STRING", "description": "Text to write, for the write action."},
        "confirm": {
            "type": "BOOLEAN",
            "description": "Must be true to actually delete or overwrite. Ask the user first.",
        },
    },
    "required": ["action", "path"],
}


@tool(
    name="file_controller",
    description=(
        "Manage files and folders: list a directory, read or write a text "
        "file, create a folder, delete, move, copy, or rename. Deleting or "
        "overwriting needs confirm=true - without it I report what would "
        "happen and you should ask the user before repeating with confirm."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def file_controller(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    path = _resolve(str(arguments.get("path") or "").strip())
    if not str(path):
        return ToolResult.failure("No path was given.")

    try:
        if action == "list":
            if not path.is_dir():
                return ToolResult.failure(f"{path} is not a folder.")
            names = sorted(p.name + ("/" if p.is_dir() else "") for p in path.iterdir())
            shown = names[:_LIST_LIMIT]
            more = f" (+{len(names) - len(shown)} more)" if len(names) > len(shown) else ""
            return ToolResult.ok(f"{len(names)} item(s): " + ", ".join(shown) + more + ".")

        if action == "read":
            if not path.is_file():
                return ToolResult.failure(f"{path} is not a file.")
            text = path.read_text(encoding="utf-8", errors="replace")
            if len(text) > _READ_LIMIT:
                text = text[:_READ_LIMIT] + " ...(truncated)"
            return ToolResult.ok(text or "(the file is empty)")

        if action == "create_dir":
            path.mkdir(parents=True, exist_ok=True)
            return ToolResult.ok(f"Folder ready: {path}.")

        if action == "write":
            content = str(arguments.get("content") or "")
            if path.exists() and not _needs_confirm(arguments):
                return ToolResult.failure(
                    f"{path} already exists; writing would overwrite it. "
                    "Confirm with the user, then repeat with confirm=true."
                )
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            return ToolResult.ok(f"Wrote {len(content)} character(s) to {path}.")

        if action == "delete":
            if not path.exists():
                return ToolResult.failure(f"{path} does not exist.")
            if not _needs_confirm(arguments):
                what = "folder and everything in it" if path.is_dir() else "file"
                return ToolResult.failure(
                    f"Deleting {path} would remove that {what}. Confirm with the "
                    "user, then repeat with confirm=true."
                )
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
            return ToolResult.ok(f"Deleted {path}.")

        if action in {"move", "copy", "rename"}:
            destination = _resolve(str(arguments.get("destination") or "").strip())
            if not str(destination):
                return ToolResult.failure(f"{action} needs a destination.")
            if destination.exists() and not _needs_confirm(arguments):
                return ToolResult.failure(
                    f"{destination} already exists; {action} would overwrite it. "
                    "Confirm, then repeat with confirm=true."
                )
            destination.parent.mkdir(parents=True, exist_ok=True)
            if action == "copy":
                if path.is_dir():
                    shutil.copytree(path, destination, dirs_exist_ok=True)
                else:
                    shutil.copy2(path, destination)
                return ToolResult.ok(f"Copied {path} to {destination}.")
            shutil.move(str(path), str(destination))
            verb = "Renamed" if action == "rename" else "Moved"
            return ToolResult.ok(f"{verb} {path} to {destination}.")

        return ToolResult.failure(
            f"Unknown action {action!r}. Use list, read, write, create_dir, "
            "delete, move, copy, or rename."
        )
    except PermissionError:
        return ToolResult.failure(f"Permission denied for {path}.")
    except OSError as exc:
        return ToolResult.failure(f"The operation failed: {exc}")
