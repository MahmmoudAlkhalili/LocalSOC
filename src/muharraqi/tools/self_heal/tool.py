"""Detect and repair the assistant's own runtime errors - with a memory of
what it already tried, so it can never chase its own tail.

``scan`` reads the two places failures land (the log file's tracebacks and
the failure ledger) and lists what is actually broken, newest first. ``fix``
takes one traceback, reads the implicated source file, asks the API pool for
a corrected file, and applies it through the selfcode airlock (backup,
compile-check, rollback).

**Loop protection is the heart of it.** Every healed signature (file + error
line) is recorded with a count. The same error coming back after two heals
means the model's fix does not hold - a third attempt would begin an
infinite self-rewrite loop, so it is REFUSED with the honest advice that
this one needs the owner and a real debugger.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import selfcode
from muharraqi.tools.api_pool import generate_text
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_LOG_TAIL_BYTES = 60_000
_MAX_SOURCE_CHARS = 24_000
_MAX_HEALS_PER_SIGNATURE = 2

_TRACE_RE = re.compile(
    r'File "(?P<file>[^"]*muharraqi[^"]*)", line (?P<line>\d+).*?\n'
    r"(?P<error>\w+(?:Error|Exception|Warning)[^\n]*)",
    re.DOTALL,
)


def _healed_path() -> Path:
    return resolve_paths().state_dir / "self_heal.json"


def _healed_counts() -> dict[str, int]:
    path = _healed_path()
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return {str(k): int(v) for k, v in loaded.items()} if isinstance(loaded, dict) else {}
    except (OSError, json.JSONDecodeError, ValueError):
        return {}

def _record_heal(signature: str) -> None:
    counts = _healed_counts()
    counts[signature] = counts.get(signature, 0) + 1
    path = _healed_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(counts, ensure_ascii=False, indent=2), encoding="utf-8")


def _signature(file: str, error: str) -> str:
    digest = hashlib.sha1(f"{file}|{error[:120]}".encode()).hexdigest()
    return digest[:16]


def _log_tail() -> str:
    """The recent log content. Injectable seam for tests."""
    path = resolve_paths().log_file
    if not path.is_file():
        return ""
    data = path.read_bytes()
    return data[-_LOG_TAIL_BYTES:].decode("utf-8", errors="replace")


def _recent_tracebacks() -> list[dict[str, str]]:
    """Distinct project-file tracebacks in the recent log, newest first."""
    found: dict[str, dict[str, str]] = {}
    for match in _TRACE_RE.finditer(_log_tail()):
        file = match.group("file")
        error = match.group("error").strip()
        signature = _signature(file, error)
        found[signature] = {
            "signature": signature,
            "file": file,
            "line": match.group("line"),
            "error": error,
        }
    return list(reversed(list(found.values())))


def _to_project_path(raw_file: str) -> str | None:
    """A traceback's absolute path as a project-relative one, if inside."""
    try:
        path = Path(raw_file).resolve()
        return path.relative_to(selfcode.project_root().resolve()).as_posix()
    except (ValueError, OSError):
        return None


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'scan' for recent runtime errors, or 'fix' one of them.",
        },
        "target": {
            "type": "STRING",
            "description": (
                "For fix: the error's signature from scan, or a distinctive "
                "part of its message."
            ),
        },
    },
    "required": ["action"],
}


@tool(
    name="self_heal",
    description=(
        "Detect and repair your own runtime errors. action='scan' lists "
        "recent tracebacks from the log plus the failure ledger. action='fix' "
        "repairs one (by signature or message fragment): the fix is compile-"
        "checked with automatic rollback and needs a restart if the module is "
        "loaded. An error already healed twice is REFUSED - a recurring error "
        "means the automatic fix does not hold and Ahmed must look himself."
    ),
    parameters=_SCHEMA,
    timeout_seconds=120.0,
)
def self_heal(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()

    if action == "scan":
        traces = _recent_tracebacks()
        from muharraqi.tools.failure_report.tool import read_entries

        ledger = read_entries()[-3:]
        if not traces and not ledger:
            return ToolResult.ok("Nothing to heal: no tracebacks in the log, ledger clean.")
        parts: list[str] = []
        counts = _healed_counts()
        for trace in traces[:5]:
            healed = counts.get(trace["signature"], 0)
            note = f" (healed {healed}x already)" if healed else ""
            parts.append(
                f"[{trace['signature']}] {trace['error'][:90]} in "
                f"{Path(trace['file']).name} line {trace['line']}{note}"
            )
        if ledger:
            parts.append(
                "ledger: " + "; ".join(str(e.get("what", "?")) for e in ledger)
            )
        return ToolResult.ok(f"{len(traces)} distinct error(s). " + " | ".join(parts))

    if action == "fix":
        wanted = str(arguments.get("target") or "").strip().lower()
        if not wanted:
            return ToolResult.failure("Which error? Give me its signature or message.")
        traces = _recent_tracebacks()
        chosen = next(
            (
                trace for trace in traces
                if wanted == trace["signature"].lower() or wanted in trace["error"].lower()
            ),
            None,
        )
        if chosen is None:
            return ToolResult.failure(
                f"No recent error matches {wanted!r} - run scan first and use "
                "what it reports."
            )

        healed_before = _healed_counts().get(chosen["signature"], 0)
        if healed_before >= _MAX_HEALS_PER_SIGNATURE:
            return ToolResult.failure(
                f"REFUSED: I already healed this exact error {healed_before} "
                "times and it keeps coming back - my fix does not hold. This "
                "one needs you and a real debugger, sir, not a third guess."
            )

        relative = _to_project_path(chosen["file"])
        if relative is None:
            return ToolResult.failure(
                f"That error is in {Path(chosen['file']).name}, which is outside "
                "my own code - I only heal myself."
            )
        try:
            path = selfcode.guarded_path(relative, must_exist=True)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(str(exc))
        source = path.read_text(encoding="utf-8")
        if len(source) > _MAX_SOURCE_CHARS:
            return ToolResult.failure(f"{relative} is too large to heal in one pass.")

        context.log(f"self_heal: fixing {chosen['error'][:60]} in {relative}")
        prompt = (
            "You are repairing a Python file in a strictly-typed project "
            "(3.11, line length <= 100). This runtime error occurred:\n"
            f"  {chosen['error']}\n  at line {chosen['line']} of {relative}\n"
            "Fix the CAUSE of that error, change nothing unrelated, and "
            "return ONLY the complete corrected file - no explanations, no "
            f"fences.\n--- {relative} ---\n{source}"
        )
        generated, error = generate_text(prompt)
        if error:
            return ToolResult.failure(f"Could not generate a fix: {error}")
        cleaned = generated.strip()
        cleaned = re.sub(r"^```[a-zA-Z]*\r?\n?", "", cleaned)
        cleaned = re.sub(r"\r?\n?```$", "", cleaned).strip() + "\n"
        if len(cleaned) < len(source) * 0.5:
            return ToolResult.failure(
                "The generated fix lost more than half the file - refused as "
                "a truncated generation. Nothing changed."
            )
        try:
            outcome = selfcode.apply_change(path, cleaned)
        except selfcode.SelfCodeError as exc:
            return ToolResult.failure(f"The generated fix was rejected: {exc}.")
        _record_heal(chosen["signature"])
        attempt = healed_before + 1
        return ToolResult.ok(
            f"Healed attempt {attempt}/{_MAX_HEALS_PER_SIGNATURE} for "
            f"{chosen['error'][:60]!r} in {relative}: {outcome}. If it returns "
            "again after that, I will stop and hand it to you."
        )

    return ToolResult.failure(f"Unknown action {action!r}. Use 'scan' or 'fix'.")
