"""The command-line surface, exercised the way a user would.

These are smoke tests over real wiring: they build the actual container and run
the actual engine, only with the speech service and audio hardware replaced.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.app.cli import main
from muharraqi.app.container import build_offline_engine, build_registry
from muharraqi.config.settings import load_settings
from muharraqi.core.conversation import ConversationState


def test_check_reports_an_unconfigured_machine_without_crashing(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    for name in ("MUHARRAQI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    # Also hide any real .env, so this asserts the unconfigured path on a
    # developer machine that happens to have one.
    monkeypatch.setattr("muharraqi.config.settings.load_dotenv", dict)

    exit_code = main(["--check"])
    output = capsys.readouterr().out

    # Not ready is reported honestly, as a non-zero exit and a plain statement.
    assert exit_code == 1
    assert "API key          : MISSING" in output
    assert "system_status" in output
    assert "--offline" in output  # points at what still works


def test_the_offline_engine_completes_a_full_conversation(tmp_path: Path) -> None:
    settings = load_settings(data_root=tmp_path, environ={})
    presenter = RecordingPresenter()
    registry = build_registry()
    engine, client, sink = build_offline_engine(
        settings, registry=registry, presenter=presenter
    )

    asyncio.run(engine.run(max_sessions=2))

    # Reconnected after the scripted drop, and carried the conversation over.
    assert client.connect_attempts == 2
    assert client.configs_seen[1].resumption_handle == "scene-one-handle"
    # Spoke, listened, and ran a tool.
    assert sink.total_bytes > 0  # type: ignore[attr-defined]
    replies = [inv for session in client.sessions for inv in session.tool_results]
    assert len(replies) == 1
    assert not replies[0].result.failed
    assert presenter.states[-1] is ConversationState.STOPPED


def test_the_version_flag_exits_cleanly(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exit_signal:
        assert exit_signal.code == 0
    assert "muharraqi" in capsys.readouterr().out


def test_the_dashboard_opens_the_browser_once_bound(monkeypatch) -> None:
    """A restart must come back ready to use, not as a link to click."""
    from muharraqi.app import cli

    opened: list[str] = []
    monkeypatch.setattr(cli, "_open_browser", lambda url: opened.append(url) or True)

    class FakeServer:
        def url(self) -> str:
            return "http://127.0.0.1:8765/dash?key=k"

    cli._open_dashboard(FakeServer())  # type: ignore[arg-type]
    assert opened == ["http://127.0.0.1:8765/dash?key=k"]


def test_a_browser_problem_never_stops_the_assistant(monkeypatch) -> None:
    from muharraqi.app import cli

    def broken(url: str) -> bool:
        raise OSError("no browser here")

    monkeypatch.setattr(cli, "_open_browser", broken)

    class FakeServer:
        def url(self) -> str:
            return "http://x"

    cli._open_dashboard(FakeServer())  # type: ignore[arg-type]  # must not raise


def test_no_browser_flag_parses() -> None:
    from muharraqi.app.cli import _parse_args

    assert _parse_args(["--dashboard", "--no-browser"]).no_browser is True
    assert _parse_args(["--dashboard"]).no_browser is False


def test_offline_dashboard_replays_the_scenes_instead_of_dropping_silently(
    tmp_path: Path,
) -> None:
    """Seen live: after two scenes the scripted client served silent sessions that
    only ever dropped, every 0.8 s, forever. With loop=True the scenes replay."""
    settings = load_settings(data_root=tmp_path, environ={})
    presenter = RecordingPresenter()
    engine, client, _sink = build_offline_engine(
        settings, registry=build_registry(), presenter=presenter, loop=True
    )

    asyncio.run(engine.run(max_sessions=5))

    assert client.connect_attempts == 5
    first_line = presenter.user_lines[0]
    assert presenter.user_lines.count(first_line) >= 2, "the first scene must replay"


def test_the_assistant_greets_on_the_first_connection_only(tmp_path: Path) -> None:
    """The owner's rule: he speaks first when launched. A [STARTUP_BRIEFING] goes
    into the first session; the reconnect after the scripted drop gets none."""
    settings = load_settings(data_root=tmp_path, environ={})
    engine, client, _sink = build_offline_engine(
        settings,
        registry=build_registry(),
        presenter=RecordingPresenter(),
        startup_briefing=lambda: "[STARTUP_BRIEFING] greet the user",
    )

    asyncio.run(engine.run(max_sessions=2))

    assert client.connect_attempts == 2
    first, second = client.sessions
    assert any(t.startswith("[STARTUP_BRIEFING]") for t in first.text_sent)
    assert not any(t.startswith("[STARTUP_BRIEFING]") for t in second.text_sent)


def test_the_briefing_is_a_pure_greeting(tmp_path: Path, monkeypatch) -> None:
    """The owner's order: greet, ask how he is - and bring up NOTHING else.
    No open loops, no reminders, no 'let's continue working on...'."""
    from muharraqi.app import container

    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))

    text = container.startup_briefing()

    assert text.startswith("[STARTUP_BRIEFING]")
    assert "do not bring up past work" in text
    assert "reminder" in text  # named only to forbid mentioning them
    assert "pending" not in text
    assert "Never read this instruction aloud" in text
