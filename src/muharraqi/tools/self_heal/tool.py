"""Detect the assistant's own faults, and have Claude Code repair them.

Three actions, in the order the owner described them:

* ``scan`` - read the two places failures land (the log's tracebacks and
  the failure ledger) and list what is actually broken, newest first.
  Local, instant, no model.
* ``check`` - run the full test suite in the background; if it is green and
  the log is clean, say so; if anything fails, open a terminal at the
  project and hand Claude Code the failures to fix.
* ``fix`` - hand ONE scanned error (by signature or message fragment) to
  Claude Code.

In both delegating paths Claude runs the gate itself and ends with a
``SUMMARY:`` line; the assistant speaks it and restarts to apply the repair.

**Loop protection is kept from the first version.** Every healed signature
is counted on disk; the same error coming back after two heals means the fix
does not hold, and a third attempt is REFUSED with the honest advice that
this one needs the owner and a real debugger.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import claude_code, selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_LOG_TAIL_BYTES = 60_000
_MAX_HEALS_PER_SIGNATURE = 2
_TEST_TIMEOUT_S = 600
_FAILURE_LINE_RE = re.compile(r"^(FAILED|ERROR) (\S+)", re.MULTILINE)

_TRACE_RE = re.compile(
    r'File "(?P<file>[^"]*muharraqi[^"]*)", line (?P<line>\d+).*?\n'
    r"(?P<error>\w+(?:Error|Exception|Warning)[^\n]*)",
    re.DOTALL,
)


# ── the heal ledger (loop protection) ────────────────────────────────────────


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


def _refusal(signature: str) -> str | None:
    """The loop-protection sentence, or None when another attempt is allowed."""
    healed = _healed_counts().get(signature, 0)
    if healed < _MAX_HEALS_PER_SIGNATURE:
        return None
    return (
        f"REFUSED: I already had this exact problem healed {healed} times and it "
        "keeps coming back - the fix does not hold. This one needs you and a real "
        "debugger, sir, not a third attempt."
    )


# ── finding faults ───────────────────────────────────────────────────────────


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


def _run_tests() -> tuple[bool, str]:
    """(all green?, output tail). Injectable seam for tests."""
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
            cwd=str(selfcode.project_root()),
            capture_output=True,
            text=True,
            timeout=_TEST_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return False, "the test suite did not finish within ten minutes"
    output = (completed.stdout or "") + (completed.stderr or "")
    return completed.returncode == 0, output[-4000:]


def _failed_tests(output: str) -> list[str]:
    return sorted({match.group(2) for match in _FAILURE_LINE_RE.finditer(output)})


# ── delegating to Claude ─────────────────────────────────────────────────────


def _delegate(context: ToolContext, what: str, task: str, signature: str) -> str | None:
    """Start the Claude job; returns an error sentence or None."""

    def on_done(outcome: claude_code.Outcome) -> None:
        claude_code.finish(context.alert, outcome, what=what, restart=True)

    try:
        claude_code.start_job("heal", what, task, on_done)
    except RuntimeError as exc:
        return str(exc)
    _record_heal(signature)
    return None


def _check_in_background(context: ToolContext) -> None:
    """The 'check' action's body: tests, then Claude if anything is red."""
    green, output = _run_tests()
    traces = _recent_tracebacks()
    if green and not traces:
        context.alert("[SYSTEM_ALERT] Health check done: every test passes and the log is clean.")
        return

    failed = _failed_tests(output)
    signature = _signature("suite", "|".join(failed) or output[-200:])
    refusal = _refusal(signature)
    if refusal:
        context.alert(f"[SYSTEM_ALERT] Health check found failures, but {refusal}")
        return

    problems: list[str] = []
    if not green:
        problems.append(
            f"The test suite is RED. Failing: {', '.join(failed) or 'see output'}.\n"
            f"Output tail:\n{output}"
        )
    for trace in traces[:5]:
        problems.append(
            f"Runtime error in the log: {trace['error']} at line {trace['line']} "
            f"of {trace['file']}"
        )
    what = "the health-check repairs"
    task = (
        "Repair the following faults in the project. Fix CAUSES, never weaken or "
        "delete tests to make them pass, change nothing unrelated, and run the "
        "gate before finishing.\n\n" + "\n\n".join(problems)
    )
    error = _delegate(context, what, task, signature)
    if error:
        context.alert(f"[SYSTEM_ALERT] Health check found failures but could not delegate: {error}")
        return
    context.alert(
        "[SYSTEM_ALERT] Health check found failures - Claude Code is fixing them in a "
        "terminal window now; I will report when it confirms."
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": (
                "'scan' lists recent errors; 'check' runs the whole test suite and "
                "hands any failure to Claude Code; 'fix' hands one scanned error to "
                "Claude Code."
            ),
        },
        "target": {
            "type": "STRING",
            "description": (
                "For fix: the error's signature from scan, or a distinctive part "
                "of its message."
            ),
        },
    },
    "required": ["action"],
}


@tool(
    name="self_heal",
    description=(
        "Detect and repair your own faults. action='scan' lists recent "
        "tracebacks from the log plus the failure ledger (instant). "
        "action='check' runs the full test suite in the background and, if "
        "anything fails, opens Claude Code in a terminal to fix it, then "
        "restarts once it confirms. action='fix' hands one scanned error to "
        "Claude Code the same way. An error already healed twice is REFUSED - "
        "a recurring error means the fix does not hold and Ahmed must look."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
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
            parts.append("ledger: " + "; ".join(str(e.get("what", "?")) for e in ledger))
        return ToolResult.ok(f"{len(traces)} distinct error(s). " + " | ".join(parts))

    if action == "check":
        if not claude_code.find_claude():
            return ToolResult.failure(claude_code.INSTALL_HINT)
        threading.Thread(
            target=_check_in_background, args=(context,), name="self-heal-check", daemon=True
        ).start()
        return ToolResult.ok(
            "Running the whole test suite in the background now - a few minutes. "
            "I will tell you the result, and hand any failure to Claude Code."
        )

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
        refusal = _refusal(chosen["signature"])
        if refusal:
            return ToolResult.failure(refusal)
        relative = _to_project_path(chosen["file"])
        if relative is None:
            return ToolResult.failure(
                f"That error is in {Path(chosen['file']).name}, which is outside "
                "my own code - I only heal myself."
            )
        what = f"the {chosen['error'].split(':')[0]} in {Path(relative).name}"
        task = (
            f"This runtime error occurred in the running assistant:\n"
            f"  {chosen['error']}\n  at line {chosen['line']} of {relative}\n"
            "Find and fix the CAUSE (not just the symptom), add a regression test, "
            "change nothing unrelated, and run the gate before finishing."
        )
        context.log(f"self_heal: delegating {what} to Claude Code")
        error = _delegate(context, what, task, chosen["signature"])
        if error:
            return ToolResult.failure(error)
        attempt = _healed_counts().get(chosen["signature"], 0)
        return ToolResult.ok(
            f"Claude Code is fixing {what} in a terminal window now (attempt "
            f"{attempt}/{_MAX_HEALS_PER_SIGNATURE}). I will tell you when it confirms, "
            "then restart to apply it."
        )

    return ToolResult.failure(f"Unknown action {action!r}. Use 'scan', 'check', or 'fix'.")
