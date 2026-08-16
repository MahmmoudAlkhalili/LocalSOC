"""Edit the assistant's own source files - inside the airlock.

Every mechanic (the project-tree boundary, the secrets refusal, backup,
compile-check, rollback, the needs-restart truth) lives in
:mod:`muharraqi.tools.selfcode`; this tool is the voice-facing surface:

* ``read`` a source file;
* ``edit`` one exact string into another (must match exactly once);
* ``write`` a whole file (new files allowed, under src/ and tests/ only);
* ``rollback`` a file to its most recent backup.
"""

from __future__ import annotations

import shutil
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools import selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_READ_CAP = 12_000

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'read', 'edit' (find/replace once), 'write', or 'rollback'.",
        },
        "path": {
            "type": "STRING",
            "description": "The source file, relative to the project root (e.g. "
            "'src/muharraqi/tools/weather/tool.py').",
        },
        "find": {
            "type": "STRING",
            "description": "For edit: the exact existing text (must occur exactly once).",
        },
        "replace": {"type": "STRING", "description": "For edit: the replacement text."},
        "content": {"type": "STRING", "description": "For write: the complete new file."},
    },
    "required": ["action", "path"],
}


@tool(
    name="self_edit",
    description=(
        "Edit your own source code, safely: every change is backed up, "
        "compile-checked, and rolled back automatically if it breaks. Only "
        ".py files inside this project; secrets are refused. action='read' a "
        "file, 'edit' (find must match exactly once), 'write' a whole file, "
        "'rollback' to the last backup. Changes to loaded modules need a "
        "restart (restart_self) - the result says so."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def self_edit(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    spoken = str(arguments.get("path") or "").strip()
    if not spoken:
        return ToolResult.failure("Which file? I need a path inside the project.")

    try:
        if action == "read":
            path = selfcode.guarded_path(spoken, must_exist=True)
            source = path.read_text(encoding="utf-8")
            clipped = source[:_READ_CAP]
            note = " (truncated)" if len(source) > _READ_CAP else ""
            return ToolResult.ok(f"{spoken} ({len(source)} chars{note}):\n{clipped}")

        if action == "edit":
            find = str(arguments.get("find") or "")
            replace = str(arguments.get("replace") or "")
            if not find:
                return ToolResult.failure("What should I change? 'find' is empty.")
            path = selfcode.guarded_path(spoken, must_exist=True)
            source = path.read_text(encoding="utf-8")
            occurrences = source.count(find)
            if occurrences == 0:
                return ToolResult.failure(
                    f"That exact text is not in {spoken} - nothing was changed."
                )
            if occurrences > 1:
                return ToolResult.failure(
                    f"That text occurs {occurrences} times in {spoken}; give me a "
                    "longer, unique snippet so I change the right one."
                )
            outcome = selfcode.apply_change(path, source.replace(find, replace, 1))
            return ToolResult.ok(f"Edited {spoken}: {outcome}.")

        if action == "write":
            content = str(arguments.get("content") or "")
            if not content.strip():
                return ToolResult.failure("The new file content is empty - refusing.")
            path = selfcode.guarded_path(spoken, must_exist=False)
            existed = path.is_file()
            outcome = selfcode.apply_change(path, content)
            verb = "Rewrote" if existed else "Created"
            return ToolResult.ok(f"{verb} {spoken}: {outcome}.")

        if action == "rollback":
            path = selfcode.guarded_path(spoken, must_exist=True)
            backup = selfcode.latest_backup(path)
            if backup is None:
                return ToolResult.failure(f"There is no backup of {spoken} to roll back to.")
            shutil.copy2(backup, path)
            return ToolResult.ok(
                f"Rolled {spoken} back to its previous version ({backup.name})."
            )

    except selfcode.SelfCodeError as exc:
        return ToolResult.failure(str(exc))
    except OSError as exc:
        return ToolResult.failure(f"File operation failed: {exc}")

    return ToolResult.failure(
        f"Unknown action {action!r}. Use 'read', 'edit', 'write', or 'rollback'."
    )
