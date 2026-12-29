"""Typed settings, validated at load time.

The old system read configuration as a bare dict, so a misspelled key silently
became a default and the wrong value was only discovered by watching the
assistant misbehave. Here, settings are dataclasses with declared types: an
unknown key is reported, a wrong type is rejected, and every consumer gets
attribute access with a real type instead of ``cfg.get("maybe")``.

Precedence, lowest to highest: dataclass defaults, ``settings.json``,
environment variables. Secrets are never read from ``settings.json``.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any, TypeVar

from muharraqi.config.dotenv import load_dotenv
from muharraqi.config.paths import DataPaths, resolve_paths
from muharraqi.core.errors import ConfigurationError

__all__ = [
    "API_KEY_ENV_VARS",
    "AudioSettings",
    "LocalSOCSettings",
    "ProactiveSettings",
    "PushToTalkSettings",
    "RealtimeSettings",
    "ReconnectSettings",
    "Settings",
    "StartupSettings",
    "load_settings",
]

# Checked in order; the first one set wins.
API_KEY_ENV_VARS = ("MUHARRAQI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY")

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class RealtimeSettings:
    """The speech session itself."""

    model: str = "models/gemini-2.5-flash-native-audio-preview-12-2025"
    voice: str = "Charon"
    # None means "use the built-in محرقي personality" (kernel/personality.py),
    # assembled fresh each connect by the prompt pipeline. A string here
    # replaces the base-personality step only - the dynamic steps (time,
    # identity, capability manifest, discipline) are still injected around it.
    system_instruction: str | None = None


@dataclass(frozen=True, slots=True)
class AudioSettings:
    """Device selection and capture granularity."""

    input_device: str | int | None = None
    output_device: str | int | None = None
    # ~64 ms at 16 kHz: small enough to feel responsive, large enough that the
    # per-chunk overhead stays negligible.
    capture_block_frames: int = 1024
    # Keep listening while the assistant talks so the user can interrupt it
    # naturally, as in a human conversation. Speakers can leak the assistant's
    # voice back into the microphone; headphones or acoustic echo cancellation
    # give the best full-duplex experience. Set this to true to restore the
    # protective microphone gate when echo is a problem.
    suppress_microphone_while_speaking: bool = False


@dataclass(frozen=True, slots=True)
class ProactiveSettings:
    """Unprompted check-ins when the user goes quiet."""

    # Minutes of user silence before one [PROACTIVE_CHECK] is injected. One
    # per exchange, re-armed only by real user activity. Zero disables.
    idle_minutes: float = 30.0


@dataclass(frozen=True, slots=True)
class PushToTalkSettings:
    """Optional hold-a-key mode for users who do not want an open microphone."""

    # The default is a continuous, hands-free conversation. When enabled, the
    # microphone opens only while the hotkey is held and the session closes
    # after idle_close_seconds of quiet.
    enabled: bool = False
    # The key combination to hold, in the `keyboard` library's syntax.
    hotkey: str = "ctrl+alt"
    # Seconds of quiet (no key, no reply in flight) before the session closes.
    idle_close_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class StartupSettings:
    """What happens the moment the assistant first connects."""

    # Speak a greeting on the first connection of a run (never on
    # reconnects): time of day, pending reminders, the top open loop.
    greet: bool = True


@dataclass(frozen=True, slots=True)
class ReconnectSettings:
    """How the supervisor behaves when a session drops."""

    initial_delay_seconds: float = 1.0
    max_delay_seconds: float = 60.0
    multiplier: float = 2.0
    jitter_ratio: float = 0.2
    # A session that survives this long is treated as healthy, so the next drop
    # starts backing off from scratch instead of inheriting an old long delay.
    healthy_session_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class LocalSOCSettings:
    """Offline LocalSOC analyst assistant configuration (Ollama + Sigma + BM25 + Guard)."""

    enabled: bool = True
    ollama_url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:3b"
    cpu_only: bool = True
    guard_enabled: bool = True
    top_k_candidates: int = 5
    language: str = "ar"
    chainsaw_path: str | None = None
    chainsaw_mapping: str | None = None
    sigma_rules_dir: str | None = None
    mitre_path: str | None = None


@dataclass(frozen=True, slots=True)
class Settings:
    """The whole configuration surface."""

    api_key: str | None = None
    realtime: RealtimeSettings = RealtimeSettings()
    audio: AudioSettings = AudioSettings()
    reconnect: ReconnectSettings = ReconnectSettings()
    proactive: ProactiveSettings = ProactiveSettings()
    startup: StartupSettings = StartupSettings()
    push_to_talk: PushToTalkSettings = PushToTalkSettings()
    localsoc: LocalSOCSettings = LocalSOCSettings()
    log_level: str = "INFO"
    paths: DataPaths | None = None

    def require_api_key(self) -> str:
        """Return the key, or explain precisely how to supply one."""
        if self.api_key:
            return self.api_key
        raise ConfigurationError(
            "No API key configured. Set one of "
            + ", ".join(API_KEY_ENV_VARS)
            + " in the environment, or place {\"api_key\": \"...\"} in "
            + str(self.paths.secrets_file if self.paths else "data/config/secrets.json")
        )


def _read_json_object(path: Path, *, label: str) -> dict[str, Any]:
    """Read a JSON object, or fail loudly. A missing file is not a failure."""
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"{label} at {path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigurationError(f"{label} at {path} must contain a JSON object")
    return raw


def _coerce(value: Any, annotation: Any, *, where: str) -> Any:
    """Convert a JSON value to the declared field type, or reject it.

    Only the handful of shapes settings actually use are supported; anything
    else is a configuration error rather than a silent pass-through.
    """
    # Checked before int: ``isinstance(True, int)`` is True in Python, so a
    # bool field would otherwise accept 1 and an int field would accept true.
    if annotation in (bool, "bool"):
        if not isinstance(value, bool):
            raise ConfigurationError(f"{where} must be true or false, got {value!r}")
        return value
    if annotation in (float, "float"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigurationError(f"{where} must be a number, got {value!r}")
        return float(value)
    if annotation in (int, "int"):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigurationError(f"{where} must be an integer, got {value!r}")
        return value
    if annotation in (str, "str"):
        if not isinstance(value, str):
            raise ConfigurationError(f"{where} must be a string, got {value!r}")
        return value
    if annotation == "str | None":
        if value is not None and not isinstance(value, str):
            raise ConfigurationError(f"{where} must be a string or null, got {value!r}")
        return value
    return value


def _build_section(section_type: type[T], data: Mapping[str, Any], *, where: str) -> T:
    """Instantiate one settings dataclass from a mapping, validating keys."""
    assert is_dataclass(section_type)
    known = {f.name: f for f in fields(section_type)}
    unknown = sorted(set(data) - set(known))
    if unknown:
        raise ConfigurationError(
            f"unknown setting(s) in {where}: {', '.join(unknown)}. "
            f"Valid keys: {', '.join(sorted(known))}"
        )
    kwargs = {
        key: _coerce(value, known[key].type, where=f"{where}.{key}")
        for key, value in data.items()
    }
    return section_type(**kwargs)


def load_settings(
    *,
    data_root: Path | str | None = None,
    environ: Mapping[str, str] | None = None,
    use_dotenv: bool = True,
) -> Settings:
    """Load settings from disk and environment.

    ``environ`` is injectable so tests never mutate the real process
    environment; passing it also disables ``.env`` discovery, keeping tests
    hermetic.
    """
    if environ is None:
        # A real shell variable outranks the file, so a one-off override works.
        env: Mapping[str, str] = {**load_dotenv(), **os.environ} if use_dotenv else os.environ
    else:
        env = environ
    paths = resolve_paths(data_root)

    file_data = _read_json_object(paths.settings_file, label="settings")
    section_types = {
        "realtime": RealtimeSettings,
        "audio": AudioSettings,
        "reconnect": ReconnectSettings,
        "proactive": ProactiveSettings,
        "startup": StartupSettings,
        "push_to_talk": PushToTalkSettings,
        "localsoc": LocalSOCSettings,
    }
    top_level_keys = {"log_level"}
    unknown = sorted(set(file_data) - set(section_types) - top_level_keys)
    if unknown:
        raise ConfigurationError(
            f"unknown top-level setting(s) in {paths.settings_file}: {', '.join(unknown)}. "
            f"Valid keys: {', '.join(sorted(set(section_types) | top_level_keys))}"
        )

    sections: dict[str, Any] = {}
    for name, section_type in section_types.items():
        raw_section = file_data.get(name, {})
        if not isinstance(raw_section, Mapping):
            raise ConfigurationError(f"setting {name!r} must be a JSON object")
        sections[name] = _build_section(section_type, raw_section, where=name)

    log_level = str(file_data.get("log_level", "INFO")).upper()
    if env.get("MUHARRAQI_LOG_LEVEL"):
        log_level = env["MUHARRAQI_LOG_LEVEL"].upper()

    # Secrets: environment (including .env) first, then the dedicated secrets
    # file. The key is never accepted from settings.json, so that file stays
    # safe to share.
    api_key: str | None = None
    for name in API_KEY_ENV_VARS:
        value = env.get(name, "").strip()
        if value:
            api_key = value
            break
    if not api_key:
        secrets = _read_json_object(paths.secrets_file, label="secrets")
        candidate = secrets.get("api_key")
        if candidate is not None and not isinstance(candidate, str):
            raise ConfigurationError(f"api_key in {paths.secrets_file} must be a string")
        api_key = (candidate or "").strip() or None

    localsoc_cfg: LocalSOCSettings = sections["localsoc"]
    env_model = env.get("LOCALSOC_MODEL", "").strip()
    env_ollama = env.get("LOCALSOC_OLLAMA_URL", "").strip()
    env_cpu = env.get("LOCALSOC_CPU_ONLY", "").strip().lower()
    if env_model or env_ollama or env_cpu in {"0", "1", "true", "false"}:
        localsoc_cfg = LocalSOCSettings(
            enabled=localsoc_cfg.enabled,
            ollama_url=env_ollama or localsoc_cfg.ollama_url,
            model=env_model or localsoc_cfg.model,
            cpu_only=(
                env_cpu in {"1", "true"}
                if env_cpu in {"0", "1", "true", "false"}
                else localsoc_cfg.cpu_only
            ),
            guard_enabled=localsoc_cfg.guard_enabled,
            top_k_candidates=localsoc_cfg.top_k_candidates,
            language=localsoc_cfg.language,
            chainsaw_path=localsoc_cfg.chainsaw_path,
            chainsaw_mapping=localsoc_cfg.chainsaw_mapping,
            sigma_rules_dir=localsoc_cfg.sigma_rules_dir,
            mitre_path=localsoc_cfg.mitre_path,
        )

    return Settings(
        api_key=api_key,
        realtime=sections["realtime"],
        audio=sections["audio"],
        reconnect=sections["reconnect"],
        proactive=sections["proactive"],
        startup=sections["startup"],
        push_to_talk=sections["push_to_talk"],
        localsoc=localsoc_cfg,
        log_level=log_level,
        paths=paths,
    )
