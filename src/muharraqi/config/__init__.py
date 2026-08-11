"""Typed settings and the single source of truth for file locations."""

from muharraqi.config.paths import DataPaths, resolve_paths
from muharraqi.config.settings import (
    AudioSettings,
    RealtimeSettings,
    Settings,
    load_settings,
)

__all__ = [
    "AudioSettings",
    "DataPaths",
    "RealtimeSettings",
    "Settings",
    "load_settings",
    "resolve_paths",
]
