"""Timed reminders that survive restarts and are *spoken* when they fire.

Pending reminders persist in ``data/state/reminders.json``; the composition
root re-arms them at startup (:func:`rearm_persisted`), so a restart no longer
forgets them - which is what let the old 24-hour honesty cap rise to 30 days.
A reminder that came due while the assistant was off fires shortly after
startup, marked overdue, rather than being silently dropped.

Firing goes through ``ToolContext.alert`` into the live session as a
``[SYSTEM_ALERT]``, which the personality's protocol turns into natural
speech in the user's language.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_DAYS = 30.0
#: Grace before an overdue reminder fires at startup, so the engine's loop is
#: up and the alert is spoken rather than only printed.
_OVERDUE_DELAY_S = 6.0

_lock = threading.Lock()
#: Armed timers by reminder id, so re-arming never doubles a timer.
_timers: dict[str, threading.Timer] = {}


def _store_path(root: Path | None = None) -> Path:
    return resolve_paths(root).state_dir / "reminders.json"


def _load(root: Path | None = None) -> list[dict[str, Any]]:
    path = _store_path(root)
    if not path.is_file():
        return []
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    return loaded if isinstance(loaded, list) else []


def _save(entries: list[dict[str, Any]], root: Path | None = None) -> None:
    path = _store_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_suffix(".json.tmp")
    scratch.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    scratch.replace(path)


def pending_count(root: Path | None = None) -> int:
    """How many reminders are waiting - for the startup greeting."""
    return len(_load(root))


def _remove(reminder_id: str, root: Path | None = None) -> None:
    with _lock:
        _timers.pop(reminder_id, None)
        _save([e for e in _load(root) if e.get("id") != reminder_id], root)


def _arm(
    entry: dict[str, Any],
    alert: Callable[[str], None],
    *,
    root: Path | None = None,
    overdue_delay: float = _OVERDUE_DELAY_S,
) -> None:
    """Start (or restart) the timer for one persisted reminder."""
    reminder_id = str(entry["id"])
    fire_at = datetime.fromisoformat(str(entry["fire_at"]))
    delay = (fire_at - datetime.now()).total_seconds()
    overdue = delay <= 0

    def fire() -> None:
        _remove(reminder_id, root)
        note = " (this came due while I was offline)" if overdue else ""
        alert(
            "[SYSTEM_ALERT] Reminder for the user, set at their request: "
            f"{entry.get('message', '')}{note}"
        )

    timer = threading.Timer(max(delay, overdue_delay if overdue else 0.0), fire)
    timer.daemon = True
    with _lock:
        existing = _timers.pop(reminder_id, None)
        if existing is not None:
            existing.cancel()
        _timers[reminder_id] = timer
    timer.start()


def rearm_persisted(
    alert: Callable[[str], None],
    *,
    root: Path | None = None,
    overdue_delay: float = _OVERDUE_DELAY_S,
) -> int:
    """Re-arm every persisted reminder. Called once by the composition root.

    Returns how many were armed, so startup can log it honestly.
    """
    entries = _load(root)
    for entry in entries:
        try:
            _arm(entry, alert, root=root, overdue_delay=overdue_delay)
        except (KeyError, ValueError):
            continue  # One corrupt entry must not strand the rest.
    return len(entries)


def _parse_at(raw: str) -> datetime | None:
    """'HH:MM' today, or tomorrow if that moment has already passed."""
    try:
        hour, minute = raw.strip().split(":")
        moment = datetime.now().replace(
            hour=int(hour), minute=int(minute), second=0, microsecond=0
        )
    except ValueError:
        return None
    if moment <= datetime.now():
        moment += timedelta(days=1)
    return moment


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'set' to create a reminder, 'list' to hear what is pending.",
        },
        "message": {
            "type": "STRING",
            "description": "What to remind the user about, in their own words.",
        },
        "minutes": {
            "type": "NUMBER",
            "description": "Fire this many minutes from now.",
        },
        "at": {
            "type": "STRING",
            "description": "Fire at this 24h clock time, e.g. '19:30'.",
        },
    },
    "required": ["action"],
}


@tool(
    name="reminder",
    description=(
        "Set a timed reminder that will be spoken aloud when it fires - "
        "including after a restart, since reminders persist on disk. "
        "action='set' with a message plus either minutes (from now) or at "
        "('HH:MM'); action='list' reads back what is pending. Up to 30 days "
        "ahead."
    ),
    parameters=_SCHEMA,
    timeout_seconds=10.0,
)
def reminder(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "set").strip().lower()

    if action == "list":
        entries = sorted(_load(), key=lambda entry: str(entry.get("fire_at", "")))
        if not entries:
            return ToolResult.ok("No reminders are pending.")
        lines = [
            f"{str(entry.get('fire_at', ''))[:16].replace('T', ' ')}: "
            f"{entry.get('message', '')}"
            for entry in entries
        ]
        return ToolResult.ok(f"{len(lines)} pending - " + "; ".join(lines) + ".")

    if action != "set":
        return ToolResult.failure(f"Unknown action {action!r}; use 'set' or 'list'.")

    message = str(arguments.get("message") or "").strip()
    if not message:
        return ToolResult.failure("A reminder needs a message.")

    fire_at: datetime | None = None
    minutes = arguments.get("minutes")
    if minutes is not None:
        try:
            delay_minutes = float(minutes)
        except (TypeError, ValueError):
            return ToolResult.failure(f"'minutes' must be a number, got {minutes!r}.")
        if delay_minutes <= 0:
            return ToolResult.failure("'minutes' must be positive.")
        fire_at = datetime.now() + timedelta(minutes=delay_minutes)
    elif arguments.get("at"):
        fire_at = _parse_at(str(arguments["at"]))
        if fire_at is None:
            return ToolResult.failure(f"Could not read {arguments['at']!r} as HH:MM.")
    else:
        return ToolResult.failure("Give either 'minutes' or 'at' for when to fire.")

    if fire_at - datetime.now() > timedelta(days=_MAX_DAYS):
        return ToolResult.failure(
            f"That is over {_MAX_DAYS:.0f} days away - too far to promise reliably."
        )

    entry = {
        "id": uuid.uuid4().hex,
        # Full precision: truncating to seconds can make a near-term reminder
        # look already-due, shunting it onto the slow overdue path.
        "fire_at": fire_at.isoformat(),
        "message": message,
    }
    with _lock:
        _save([*_load(), entry])
    _arm(entry, context.alert)

    when = fire_at.strftime("%H:%M" if fire_at.date() == datetime.now().date() else "%b %d, %H:%M")
    return ToolResult.ok(f"Reminder set for {when} - {message}.")
