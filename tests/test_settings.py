"""Settings loading: defaults, overrides, and loud rejection of mistakes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from muharraqi.config.paths import resolve_paths
from muharraqi.config.settings import load_settings
from muharraqi.core.errors import ConfigurationError


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_defaults_apply_when_nothing_is_configured(tmp_path: Path) -> None:
    settings = load_settings(data_root=tmp_path, environ={})

    assert settings.realtime.voice == "Charon"
    assert settings.reconnect.initial_delay_seconds == 1.0
    assert settings.audio.capture_block_frames == 1024
    assert settings.api_key is None


def test_file_values_override_defaults(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    _write(
        paths.settings_file,
        {"realtime": {"voice": "Puck"}, "reconnect": {"max_delay_seconds": 12.0}},
    )

    settings = load_settings(data_root=tmp_path, environ={})

    assert settings.realtime.voice == "Puck"
    assert settings.reconnect.max_delay_seconds == 12.0
    assert settings.reconnect.initial_delay_seconds == 1.0  # untouched default


def test_a_misspelled_key_is_reported_instead_of_silently_ignored(tmp_path: Path) -> None:
    """The old system swallowed typos; a wrong value should be impossible to miss."""
    paths = resolve_paths(tmp_path)
    _write(paths.settings_file, {"realtime": {"voise": "Puck"}})

    with pytest.raises(ConfigurationError, match="voise"):
        load_settings(data_root=tmp_path, environ={})


def test_an_unknown_section_is_reported(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    _write(paths.settings_file, {"telepathy": {"enabled": True}})

    with pytest.raises(ConfigurationError, match="telepathy"):
        load_settings(data_root=tmp_path, environ={})


def test_a_wrongly_typed_value_is_rejected(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    _write(paths.settings_file, {"reconnect": {"max_delay_seconds": "soon"}})

    with pytest.raises(ConfigurationError, match="must be a number"):
        load_settings(data_root=tmp_path, environ={})


def test_malformed_json_names_the_file(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    paths.settings_file.parent.mkdir(parents=True, exist_ok=True)
    paths.settings_file.write_text("{not json", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="not valid JSON"):
        load_settings(data_root=tmp_path, environ={})


def test_the_api_key_comes_from_the_environment(tmp_path: Path) -> None:
    settings = load_settings(data_root=tmp_path, environ={"GEMINI_API_KEY": "from-env"})
    assert settings.api_key == "from-env"


def test_the_environment_wins_over_the_secrets_file(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    _write(paths.secrets_file, {"api_key": "from-file"})

    settings = load_settings(data_root=tmp_path, environ={"MUHARRAQI_API_KEY": "from-env"})
    assert settings.api_key == "from-env"


def test_the_secrets_file_is_used_when_the_environment_is_empty(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path)
    _write(paths.secrets_file, {"api_key": "from-file"})

    settings = load_settings(data_root=tmp_path, environ={})
    assert settings.api_key == "from-file"


def test_a_key_in_the_shareable_settings_file_is_refused(tmp_path: Path) -> None:
    """settings.json must stay safe to share; secrets live in their own file."""
    paths = resolve_paths(tmp_path)
    _write(paths.settings_file, {"api_key": "oops"})

    with pytest.raises(ConfigurationError, match="api_key"):
        load_settings(data_root=tmp_path, environ={})


def test_a_missing_key_explains_how_to_supply_one(tmp_path: Path) -> None:
    settings = load_settings(data_root=tmp_path, environ={})
    with pytest.raises(ConfigurationError, match="GEMINI_API_KEY"):
        settings.require_api_key()


def test_paths_are_derived_from_one_root(tmp_path: Path) -> None:
    paths = resolve_paths(tmp_path).ensure()

    assert paths.settings_file.parent == paths.config_dir
    assert paths.log_file.parent == paths.logs_dir
    assert paths.config_dir.is_dir() and paths.logs_dir.is_dir()
    # Everything stays under the single root, so state can be wiped wholesale.
    for path in (paths.config_dir, paths.logs_dir, paths.state_dir):
        assert str(path).startswith(str(paths.root))


def test_the_startup_greeting_is_on_by_default_and_can_be_switched_off(tmp_path: Path) -> None:
    assert load_settings(data_root=tmp_path, environ={}).startup.greet is True

    paths = resolve_paths(tmp_path)
    _write(paths.settings_file, {"startup": {"greet": False}})
    assert load_settings(data_root=tmp_path, environ={}).startup.greet is False


def test_open_microphone_defaults_and_push_to_talk_override(tmp_path: Path) -> None:
    settings = load_settings(data_root=tmp_path, environ={})
    assert settings.push_to_talk.enabled is False
    assert settings.audio.suppress_microphone_while_speaking is False
    assert settings.push_to_talk.hotkey == "ctrl+alt"
    assert settings.push_to_talk.idle_close_seconds == 30.0

    paths = resolve_paths(tmp_path)
    _write(
        paths.settings_file,
        {
            "push_to_talk": {"enabled": True, "hotkey": "f9"},
            "audio": {"suppress_microphone_while_speaking": True},
        },
    )
    settings = load_settings(data_root=tmp_path, environ={})
    assert settings.push_to_talk.enabled is True
    assert settings.audio.suppress_microphone_while_speaking is True
    assert settings.push_to_talk.hotkey == "f9"
