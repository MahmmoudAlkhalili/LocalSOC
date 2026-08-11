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
