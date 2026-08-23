"""Delegate engineering to Claude Code - the assistant's own developer.

The self-modification tools (self_develop, self_expand, self_heal) do not
generate code through a flash-tier model and hope it compiles. They open a
terminal in the project folder, hand Claude Code a written brief, and wait
for it to finish - exactly the way the owner develops this project himself.
Claude edits, runs the tests, lint and type-check, and ends with one
spoken-size ``SUMMARY:`` line; the assistant relays that line, and restarts
to apply the work when asked.

Why a visible terminal: the owner can watch the work happen and step in;
nothing is hidden. Why asynchronous: a real change takes minutes and a voice
turn takes seconds, so the tool returns at once and the outcome arrives later
through the same system-message channel reminders use.

Everything that touches the machine is an injectable seam - the CLI lookup,
the launch, the relaunch - so the test suite never starts a real Claude.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from muharraqi.config.paths import resolve_paths
from muharraqi.tools import selfcode

__all__ = ["Job", "Outcome", "describe_jobs", "find_claude", "finish", "start_job"]

_log = logging.getLogger(__name__)

_JOB_TIMEOUT_S = 45 * 60.0
_POLL_S = 2.0
_RESTART_GRACE_S = 10.0  # let the spoken confirmation finish before going down
_SUMMARY_PREFIX = "SUMMARY:"
_RESULT_TAIL = 400

INSTALL_HINT = (
    "Claude Code is not installed on this machine, so I cannot delegate "
    "development. Install it from claude.ai/code (npm install -g "
    "@anthropic-ai/claude-code) and log in once."
)

#: What Claude may do without asking: read and edit inside the project, run
#: the gate, use git. Anything else is denied in headless mode - Claude
#: adapts or reports it; it never blocks on a prompt nobody can answer.
_ALLOWED_TOOLS = (
    "Read", "Edit", "Write", "Glob", "Grep",
    "Bash(python:*)", "Bash(python3:*)", "Bash(pytest:*)", "Bash(ruff:*)",
    "Bash(mypy:*)", "Bash(pip:*)", "Bash(git:*)", "Bash(ls:*)", "Bash(dir:*)",
)

BRIEF_PREAMBLE = """\
You are Claude Code working inside the Muharraqi project - a voice-first
personal assistant (Python 3.11; layers core/ kernel/ tools/ adapters/ app/
memory/). Read README.md first for the conventions. The rules that matter:
- One tool = one folder src/muharraqi/tools/<name>/ with __init__.py and
  tool.py using the @tool decorator (auto-discovered); tests live in tests/.
- Honesty doctrine: ToolResult.failure for anything not done; never fabricate
  success; optional imports inside functions with honest ImportError text.
- Never touch .env, secrets.json, settings.json, or anything outside the tree.
- Before you finish, the gate must be green: python -m pytest -q,
  python -m ruff check src tests, python -m mypy. Fix anything you broke.
When you are done, write ONE line starting with 'SUMMARY:' - a plain sentence
a voice assistant can speak to its owner: what changed and whether the gate
is green. If you could not do it, say so in that line. Write that line to the
result file named at the end of this brief (the Write tool; overwrite if it
exists) as your VERY LAST action - that file is how the assistant learns you
are finished.
"""

#: Words in Claude's summary that mean the job did not actually land.
_FAILURE_WORDS = (
    "could not", "couldn't", "unable", "not done", "did not", "didn't",
    "failed", "gate is red", "not green", "blocked", "refused",
)


@dataclass
class Outcome:
    ok: bool
    summary: str
    exit_code: int | None = None


@dataclass
class Job:
    id: str
    kind: str
    what: str
    brief_path: Path
    result_path: Path
    done_path: Path
    started: datetime = field(default_factory=datetime.now)
    outcome: Outcome | None = None
    #: True once the completion handler has run (spoken, restart scheduled).
    handled: bool = False


_jobs: dict[str, Job] = {}
_lock = threading.Lock()


def find_claude() -> str | None:
    """The claude CLI, if installed. Injectable seam for tests."""
    return shutil.which("claude")


def _jobs_dir() -> Path:
    return resolve_paths().state_dir / "claude_jobs"


def _ps_quote(value: object) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _opening_prompt(brief: Path, result: Path) -> str:
    return (
        f"Read the brief at {brief} and carry it out completely. When you are "
        f"finished, as your very last action, write your one-line SUMMARY to the "
        f"file {result} with the Write tool, then stop."
    )


def _launch(claude: str, brief: Path, result: Path, done: Path, cwd: Path) -> None:
    """Open a terminal in the project and run Claude on the brief.

    Injectable seam for tests - never runs in the suite.

    Windows: a visible PowerShell window running Claude Code INTERACTIVELY -
    the same interface the owner uses himself, every step shown live, and
    still taking follow-up instructions after the job. (Print mode was tried
    first and rejected: it buffers everything until the end, so a ten-minute
    job looked like an empty terminal.) Completion is Claude writing the
    result file, which the prompt and the brief both demand.

    Elsewhere: headless print mode into the same result file.
    """
    allowed = " ".join(f'"{name}"' for name in _ALLOWED_TOOLS)
    prompt = _opening_prompt(brief, result)
    if sys.platform == "win32":
        # The prompt MUST come before --allowedTools: that flag is variadic
        # and swallows everything after it (verified: a trailing prompt is
        # read as a tool name and Claude starts with no task at all).
        command = (
            f"& {_ps_quote(claude)} {_ps_quote(prompt)} --permission-mode acceptEdits "
            f"--allowedTools {allowed}"
        )
        subprocess.Popen(
            ["powershell", "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=str(cwd),
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        return
    shell = (
        f"cd '{cwd}' && '{claude}' -p '{prompt}' --permission-mode acceptEdits "
        f"--output-format text --allowedTools {allowed} > '{result}.log' 2>&1; "
        f"echo $? > '{done}'"
    )
    subprocess.Popen(["sh", "-c", shell])


def extract_summary(text: str) -> str:
    """Claude's SUMMARY line, or the tail of its output when it forgot one."""
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped.upper().startswith(_SUMMARY_PREFIX):
            return stripped[len(_SUMMARY_PREFIX):].strip()
    tail = text.strip()[-_RESULT_TAIL:]
    return tail or "Claude finished without a summary - see the terminal window."


def judge(exit_code: int | None, text: str) -> Outcome:
    """The summary's own words decide whether the job landed; a known
    non-zero exit code overrides. ``None`` means interactive mode, where
    there is no exit code - the written summary is the only verdict."""
    summary = extract_summary(text)
    lowered = summary.lower()
    ok = exit_code in (0, None) and not any(word in lowered for word in _FAILURE_WORDS)
    return Outcome(ok=ok, summary=summary, exit_code=exit_code)


def read_text_any(path: Path) -> str:
    """Read a file whatever the shell encoded it as.

    Windows PowerShell's Tee-Object writes UTF-16 with a BOM; Set-Content
    writes the ANSI code page; everything else here is UTF-8. Sniff, never
    assume - a mis-decoded SUMMARY line is an unspeakable one.
    """
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    return data.decode("utf-8", errors="replace")


def _read_outcome(job: Job) -> Outcome:
    code: int | None = None
    if job.done_path.is_file():
        try:
            code = int(read_text_any(job.done_path).strip() or "1")
        except (OSError, ValueError):
            code = 1
    try:
        text = read_text_any(job.result_path) if job.result_path.is_file() else ""
    except OSError:
        text = ""
    return judge(code, text)


def _finished(job: Job) -> bool:
    """Interactive Claude signals by writing the result file; headless by the
    exit flag. Either ends the wait."""
    if job.done_path.is_file():
        return True
    try:
        return job.result_path.is_file() and job.result_path.stat().st_size > 0
    except OSError:
        return False


def _wait(job: Job, on_done: Callable[[Outcome], None]) -> None:
    deadline = time.monotonic() + _JOB_TIMEOUT_S
    while time.monotonic() < deadline:
        if _finished(job):
            time.sleep(min(_POLL_S, 1.0))  # let the writer close the file
            job.outcome = _read_outcome(job)
            break
        time.sleep(_POLL_S)
    else:
        job.outcome = Outcome(
            ok=False,
            summary="Claude is still working after 45 minutes - check the terminal window.",
        )
    try:
        on_done(job.outcome)
    except Exception:  # noqa: BLE001 - a reporting failure must not kill the waiter
        _log.exception("claude job %s: completion handler failed", job.id)
    finally:
        job.handled = True


def start_job(kind: str, what: str, task: str, on_done: Callable[[Outcome], None]) -> Job:
    """Write the brief, open the terminal, and watch for the result.

    ``what`` is the spoken name of the work ("the new dice_roll tool");
    ``task`` is the brief body. Raises RuntimeError with a speakable reason
    when Claude Code is not available.
    """
    claude = find_claude()
    if not claude:
        raise RuntimeError(INSTALL_HINT)
    root = selfcode.project_root()
    job_id = f"{datetime.now():%Y%m%d-%H%M%S}-{kind}"
    folder = _jobs_dir() / job_id
    folder.mkdir(parents=True, exist_ok=True)
    brief = folder / "brief.md"
    result = folder / "result.txt"
    brief.write_text(
        f"{BRIEF_PREAMBLE}\n# THE TASK\n\n{task.strip()}\n\n"
        f"# WHEN FINISHED\n\nWrite the SUMMARY line to this file: {result}\n",
        encoding="utf-8",
    )
    job = Job(
        id=job_id,
        kind=kind,
        what=what,
        brief_path=brief,
        result_path=result,
        done_path=folder / "done.flag",
    )
    _launch(claude, brief, job.result_path, job.done_path, root)
    with _lock:
        _jobs[job_id] = job
    threading.Thread(
        target=_wait, args=(job, on_done), name=f"claude-{job_id}", daemon=True
    ).start()
    return job


def describe_jobs() -> str:
    """A spoken status of every job this session."""
    with _lock:
        jobs = list(_jobs.values())
    if not jobs:
        return "No Claude Code jobs have been started this session."
    parts: list[str] = []
    for job in jobs:
        if job.outcome is None:
            minutes = int((datetime.now() - job.started).total_seconds() // 60)
            parts.append(f"{job.what}: still running ({minutes} min, see the terminal window)")
        else:
            state = "done" if job.outcome.ok else "did not finish"
            parts.append(f"{job.what}: {state} - {job.outcome.summary}")
    return " | ".join(parts)


# ── completion: speak it, then restart if that was the deal ──────────────────


def _schedule_relaunch(reason: str) -> None:
    """Restart after the grace period. Injectable seam for tests."""

    def go() -> None:
        from muharraqi.tools.restart_self.tool import relaunch

        error = relaunch(reason)
        if error:
            _log.error("relaunch after Claude job refused: %s", error)

    timer = threading.Timer(_RESTART_GRACE_S, go)
    timer.daemon = True
    timer.start()


def finish(alert: Callable[[str], None], outcome: Outcome, *, what: str, restart: bool) -> None:
    """The completion handler every delegating tool uses.

    Speaks the outcome through the system-message channel. On success with
    ``restart`` requested, checks the spine FIRST (a refusal must be spoken,
    not discovered after the process is gone) and then relaunches after a
    grace period so the confirmation finishes playing.
    """
    if not outcome.ok:
        alert(f"[SYSTEM_ALERT] Claude Code could not finish {what}: {outcome.summary}")
        return
    if not restart:
        alert(
            f"[SYSTEM_ALERT] Claude Code finished {what}: {outcome.summary} "
            "Say 'restart yourself' when you want it applied."
        )
        return
    broken = selfcode.spine_check()
    if broken:
        alert(
            f"[SYSTEM_ALERT] Claude Code finished {what}: {outcome.summary} "
            "But I cannot restart - the source tree does not parse: "
            + "; ".join(broken[:3])
        )
        return
    alert(
        f"[SYSTEM_ALERT] Claude Code finished {what}: {outcome.summary} "
        "Restarting in ten seconds to apply it."
    )
    _schedule_relaunch(f"apply {what}")
