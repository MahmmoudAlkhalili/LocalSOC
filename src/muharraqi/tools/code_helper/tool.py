"""Write, explain, or fix code files on request.

Three actions, three safety rules:

* ``write`` saves NEW code (to the Desktop by default) and never overwrites -
  an existing name gets a numbered sibling. Deliberate overwrites belong to
  ``file_controller`` with its confirm gate.
* ``fix`` writes the corrected code to a ``_fixed`` sibling and leaves the
  original byte-for-byte untouched - a voice assistant must never be able to
  destroy the only copy of a file it misunderstood.
* ``explain`` only reads.

Generation goes through the shared api_pool: every Gemini key in turn, then
Groq - a quota day degrades to a different provider, never to an excuse.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.api_pool import generate_text
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_SOURCE_CHARS = 14_000

_EXTENSIONS = {
    "python": ".py", "py": ".py", "javascript": ".js", "js": ".js",
    "typescript": ".ts", "ts": ".ts", "html": ".html", "css": ".css",
    "java": ".java", "c": ".c", "cpp": ".cpp", "csharp": ".cs", "cs": ".cs",
    "go": ".go", "rust": ".rs", "ruby": ".rb", "php": ".php", "sql": ".sql",
    "bash": ".sh", "shell": ".sh", "powershell": ".ps1", "json": ".json",
}


def _clean_code(text: str) -> str:
    """Strip markdown fences the model loves to add."""
    text = text.strip()
    text = re.sub(r"^```[a-zA-Z]*\r?\n?", "", text)
    text = re.sub(r"\r?\n?```$", "", text)
    return text.strip()


def _fresh_path(target: Path) -> Path:
    """Never overwrite: an existing name gets a numbered sibling."""
    if not target.exists():
        return target
    counter = 2
    while True:
        candidate = target.with_name(f"{target.stem}_{counter}{target.suffix}")
        if not candidate.exists():
            return candidate
        counter += 1


def _read_source(spoken: str) -> tuple[Path | None, str]:
    path = Path(spoken).expanduser()
    if not path.is_file():
        return None, f"There is no file at {spoken!r}."
    try:
        return path, path.read_text(encoding="utf-8", errors="replace")[:_MAX_SOURCE_CHARS]
    except OSError as exc:
        return None, f"Could not read {path.name}: {exc}"


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'write' new code, 'explain' a file, or 'fix' a file.",
        },
        "description": {
            "type": "STRING",
            "description": (
                "For 'write': what the code should do. For 'fix': what is wrong. "
                "For 'explain': an optional specific question."
            ),
        },
        "path": {
            "type": "STRING",
            "description": "For 'explain'/'fix': the source file. For 'write': where to save.",
        },
        "language": {
            "type": "STRING",
            "description": "For 'write': the language (default python).",
        },
    },
    "required": ["action"],
}


@tool(
    name="code_helper",
    description=(
        "Work with code files: action='write' generates a new program from a "
        "description and saves it (Desktop by default, never overwriting), "
        "'explain' reads a code file and explains what it does, 'fix' writes a "
        "corrected copy next to the original without touching it. Use for "
        "'write me a script that...', 'explain this file', 'fix the bug in...'."
    ),
    parameters=_SCHEMA,
    timeout_seconds=60.0,
)
def code_helper(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    description = str(arguments.get("description") or "").strip()
    spoken_path = str(arguments.get("path") or "").strip()
    language = str(arguments.get("language") or "python").strip().lower()

    if action == "write":
        if not description:
            return ToolResult.failure("What should the code do? I need a description.")
        prompt = (
            f"Write a complete, runnable {language} program: {description}\n"
            "Return ONLY the code - no explanations, no markdown fences. Include "
            "brief comments where they help."
        )
        code, error = generate_text(prompt)
        if error:
            return ToolResult.failure(error)
        code = _clean_code(code)
        suffix = _EXTENSIONS.get(language, ".py")
        if spoken_path:
            target = Path(spoken_path).expanduser()
            if not target.is_absolute():
                target = Path.home() / "Desktop" / target
        else:
            slug = re.sub(r"[^\w]+", "_", description.lower()).strip("_")[:40] or "code"
            target = Path.home() / "Desktop" / f"{slug}{suffix}"
        target = _fresh_path(target)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code + "\n", encoding="utf-8")
        except OSError as exc:
            return ToolResult.failure(f"The code was generated but saving failed: {exc}")
        lines = code.count("\n") + 1
        return ToolResult.ok(f"Wrote {lines} lines of {language} to {target}.")

    if action == "explain":
        if not spoken_path:
            return ToolResult.failure("Which file should I explain? I need its path.")
        path, source = _read_source(spoken_path)
        if path is None:
            return ToolResult.failure(source)
        ask = description or "What does this code do?"
        prompt = (
            f"{ask}\nAnswer in 2-4 plain sentences for a spoken reply.\n"
            f"--- {path.name} ---\n{source}"
        )
        answer, error = generate_text(prompt)
        if error:
            return ToolResult.failure(error)
        return ToolResult.ok(answer)

    if action == "fix":
        if not spoken_path:
            return ToolResult.failure("Which file should I fix? I need its path.")
        path, source = _read_source(spoken_path)
        if path is None:
            return ToolResult.failure(source)
        problem = description or "Find and fix any bugs."
        prompt = (
            f"Fix this code. The problem: {problem}\n"
            "Return ONLY the complete corrected file - no explanations, no "
            f"markdown fences.\n--- {path.name} ---\n{source}"
        )
        fixed, error = generate_text(prompt)
        if error:
            return ToolResult.failure(error)
        target = _fresh_path(path.with_name(f"{path.stem}_fixed{path.suffix}"))
        try:
            target.write_text(_clean_code(fixed) + "\n", encoding="utf-8")
        except OSError as exc:
            return ToolResult.failure(f"The fix was generated but saving failed: {exc}")
        return ToolResult.ok(
            f"Fixed copy saved to {target}. The original {path.name} is untouched."
        )

    return ToolResult.failure(
        f"Unknown action {action!r}. Use 'write', 'explain', or 'fix'."
    )
