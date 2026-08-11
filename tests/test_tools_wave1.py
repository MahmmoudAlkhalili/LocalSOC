"""The first wave of capability slices: open_web, open_app, weather,
reminder, mic_check, failure_report.

Bodies are called directly (the @tool decorator returns them unchanged) with
seams monkeypatched, so no test opens a browser, launches an app, or touches
the network.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.failure_report import tool as failure_report_module
from muharraqi.tools.failure_report.tool import failure_report
from muharraqi.tools.open_app import tool as open_app_module
from muharraqi.tools.open_app.tool import open_app
from muharraqi.tools.open_web import tool as open_web_module
from muharraqi.tools.open_web.tool import open_web
from muharraqi.tools.registry import ToolRegistry
from muharraqi.tools.reminder.tool import reminder
from muharraqi.tools.weather import tool as weather_module
from muharraqi.tools.weather.tool import weather


def _context(alerts: list[str] | None = None) -> ToolContext:
    sink = alerts if alerts is not None else []
    return ToolContext(presenter=RecordingPresenter(), system_message=sink.append)


# ── open_web ─────────────────────────────────────────────────────────────────


def test_a_query_becomes_a_search_in_the_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(open_web_module, "_open_url", lambda url: opened.append(url) or True)

    result = open_web({"query": "gemini live api"}, _context())

    assert not result.failed
    assert opened == ["https://www.google.com/search?q=gemini+live+api"]


def test_a_bare_domain_gets_a_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(open_web_module, "_open_url", lambda url: opened.append(url) or True)

    result = open_web({"url": "github.com"}, _context())

    assert not result.failed
    assert opened == ["https://github.com"]


def test_nothing_to_open_is_an_honest_failure() -> None:
    result = open_web({}, _context())
    assert result.failed


# ── open_app ─────────────────────────────────────────────────────────────────


def test_a_known_alias_launches(monkeypatch: pytest.MonkeyPatch) -> None:
    launched: list[str] = []
    monkeypatch.setattr(open_app_module, "_start", launched.append)

    result = open_app({"name": "Calculator"}, _context())

    assert not result.failed
    assert launched == ["calc"]


def test_an_unfindable_app_fails_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(target: str) -> None:
        raise OSError("not found")

    monkeypatch.setattr(open_app_module, "_start", refuse)
    monkeypatch.setattr(open_app_module, "_find_shortcut", lambda name: None)

    result = open_app({"name": "definitely-not-installed-xyz"}, _context())

    assert result.failed
    assert "Could not find" in result.text


def test_a_start_menu_shortcut_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    launched: list[str] = []

    def start(target: str) -> None:
        if not target.endswith(".lnk"):
            raise OSError("not on PATH")
        launched.append(target)

    monkeypatch.setattr(open_app_module, "_start", start)
    monkeypatch.setattr(
        open_app_module,
        "_find_shortcut",
        lambda name: Path("C:/Start Menu/Adobe Photoshop 2024.lnk"),
    )

    result = open_app({"name": "photoshop"}, _context())

    assert not result.failed
    assert launched and launched[0].endswith("Adobe Photoshop 2024.lnk")


# ── weather ──────────────────────────────────────────────────────────────────


def _fake_weather_service(url: str) -> dict[str, Any]:
    if "geocoding" in url:
        return {
            "results": [
                {"name": "Muharraq", "country": "Bahrain", "latitude": 26.25, "longitude": 50.6}
            ]
        }
    return {
        "current": {
            "temperature_2m": 38.2,
            "relative_humidity_2m": 64,
            "wind_speed_10m": 18.0,
            "weather_code": 0,
        }
    }


def test_weather_speaks_the_conditions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(weather_module, "_fetch_json", _fake_weather_service)

    result = weather({}, _context())

    assert not result.failed
    assert "Muharraq, Bahrain" in result.text
    assert "38 degrees" in result.text
    assert "clear sky" in result.text


def test_an_unknown_city_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(weather_module, "_fetch_json", lambda url: {"results": []})
    result = weather({"city": "Atlantis"}, _context())
    assert result.failed
    assert "Atlantis" in result.text


def test_a_dead_network_is_an_honest_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(url: str) -> dict[str, Any]:
        raise OSError("no route to host")

    monkeypatch.setattr(weather_module, "_fetch_json", explode)
    result = weather({}, _context())
    assert result.failed
    assert "weather service" in result.text


# ── reminder ─────────────────────────────────────────────────────────────────


def test_a_reminder_fires_and_is_spoken_into_the_conversation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    alerts: list[str] = []
    context = _context(alerts)

    result = reminder(
        {"action": "set", "message": "check the oven", "minutes": 0.002}, context
    )
    assert not result.failed

    deadline = time.monotonic() + 2.0
    while not alerts and time.monotonic() < deadline:
        time.sleep(0.02)

    assert alerts, "the reminder never fired"
    assert "check the oven" in alerts[0]
    assert alerts[0].startswith("[SYSTEM_ALERT]")
    # A fired reminder leaves the store: it must not fire again after restart.
    listed = reminder({"action": "list"}, context)
    assert "check the oven" not in listed.text


def test_pending_reminders_are_listable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    context = _context()
    reminder({"action": "set", "message": "call the bank", "minutes": 30}, context)

    listed = reminder({"action": "list"}, context)

    assert not listed.failed
    assert "call the bank" in listed.text


def test_a_reminder_with_no_timing_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    result = reminder({"action": "set", "message": "vague intent"}, _context())
    assert result.failed


def test_a_week_ahead_is_now_promisable_but_a_year_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Persistence raised the honest ceiling from 24 hours to 30 days."""
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    week = reminder(
        {"action": "set", "message": "next week", "minutes": 60 * 24 * 7}, _context()
    )
    assert not week.failed

    year = reminder(
        {"action": "set", "message": "next year", "minutes": 60 * 24 * 365}, _context()
    )
    assert year.failed


def test_persisted_reminders_survive_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole point of persistence: set, 'restart', re-arm, fire."""
    from muharraqi.tools.reminder import tool as reminder_module

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    reminder({"action": "set", "message": "after the restart", "minutes": 0.003}, _context())

    # Simulate the restart: kill every in-memory timer, as process death would.
    with reminder_module._lock:
        for timer in reminder_module._timers.values():
            timer.cancel()
        reminder_module._timers.clear()

    alerts: list[str] = []
    armed = reminder_module.rearm_persisted(alerts.append, overdue_delay=0.05)
    assert armed == 1

    deadline = time.monotonic() + 2.0
    while not alerts and time.monotonic() < deadline:
        time.sleep(0.02)

    assert alerts, "the re-armed reminder never fired"
    assert "after the restart" in alerts[0]


def test_an_overdue_reminder_fires_at_startup_marked_late(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Came due while the assistant was off: spoken late, never dropped."""
    import json as json_module
    from datetime import datetime, timedelta

    from muharraqi.tools.reminder import tool as reminder_module

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    store = tmp_path / "state" / "reminders.json"
    store.parent.mkdir(parents=True)
    past = (datetime.now() - timedelta(hours=2)).isoformat(timespec="seconds")
    store.write_text(
        json_module.dumps([{"id": "late1", "fire_at": past, "message": "missed call"}]),
        encoding="utf-8",
    )

    alerts: list[str] = []
    reminder_module.rearm_persisted(alerts.append, overdue_delay=0.05)

    deadline = time.monotonic() + 2.0
    while not alerts and time.monotonic() < deadline:
        time.sleep(0.02)

    assert alerts, "the overdue reminder never fired"
    assert "missed call" in alerts[0]
    assert "offline" in alerts[0]


# ── failure_report ───────────────────────────────────────────────────────────


def test_failures_are_recorded_and_read_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))

    recorded = failure_report(
        {"action": "record", "what": "open the pod bay doors", "why": "no such tool"},
        _context(),
    )
    assert not recorded.failed
    assert recorded.silent, "bookkeeping must not be narrated over the failure itself"

    report = failure_report({"action": "report"}, _context())
    assert not report.failed
    assert "open the pod bay doors" in report.text
    assert "no such tool" in report.text

    entries = failure_report_module.read_entries()
    assert len(entries) == 1


def test_an_empty_ledger_reports_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    report = failure_report({"action": "report"}, _context())
    assert not report.failed
    assert "empty" in report.text


def test_recording_without_what_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    assert failure_report({"action": "record"}, _context()).failed


# ── the wave as a whole ──────────────────────────────────────────────────────


def test_every_wave_one_slice_is_discovered() -> None:
    registry = ToolRegistry()
    failures = registry.discover()
    assert failures == []
    for name in (
        "failure_report",
        "mic_check",
        "open_app",
        "open_web",
        "reminder",
        "system_status",
        "weather",
    ):
        assert name in registry, f"slice {name!r} was not discovered"
    # And every declaration survives the empty-schema guard.
    for declaration in registry.declarations():
        parameters = declaration.get("parameters")
        assert parameters is None or parameters.get("properties")


def test_mic_check_returns_a_diagnosis_not_a_crash() -> None:
    """Runs against the real machine: any honest outcome is acceptable -
    a device roster, or a clear failure naming the cause."""
    from muharraqi.tools.mic_check.tool import mic_check

    result = mic_check({"probe": False}, _context())

    assert isinstance(result, ToolResult)
    assert result.text.strip()
    if result.failed:
        assert "audio" in result.text.lower() or "device" in result.text.lower()
    else:
        assert "input device" in result.text


# ── save_memory & memory_status ──────────────────────────────────────────────


def test_save_memory_stores_a_fact_silently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.memory import facts
    from muharraqi.tools.save_memory.tool import save_memory

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    result = save_memory(
        {"category": "preferences", "key": "coffee", "value": "black"}, _context()
    )

    assert not result.failed
    assert result.silent, "memory saves must never be narrated"
    assert facts.load_facts(tmp_path)["preferences"]["coffee"]["value"] == "black"


def test_save_memory_routes_dialect_to_the_knowledge_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.memory import dialect
    from muharraqi.tools.save_memory.tool import save_memory

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    result = save_memory({"category": "dialect", "value": "«واجد» — a lot"}, _context())

    assert not result.failed
    digest = dialect.prompt_digest(tmp_path)
    assert digest is not None and "واجد" in digest


def test_save_memory_without_a_key_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.tools.save_memory.tool import save_memory

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    assert save_memory({"category": "notes", "value": "keyless"}, _context()).failed


def test_memory_status_searches_across_layers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.memory import facts, journal
    from muharraqi.tools.memory_status.tool import memory_status

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    facts.save_fact("projects", "rebuild", "Muharraqi step 2", root=tmp_path)
    journal.append_line("user", "how is the rebuild going", root=tmp_path)

    found = memory_status({"query": "rebuild"}, _context())
    assert not found.failed
    assert "fact projects/rebuild" in found.text
    assert "journal" in found.text

    status = memory_status({}, _context())
    assert not status.failed
    assert "1 saved fact(s)" in status.text
