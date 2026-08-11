"""Where mutable state lives.

Two rules, and every path in the system follows from them:

1. Code and state never share a directory. Everything the program writes lives
   under one ``data/`` root that can be backed up, inspected, or deleted
   wholesale without touching a line of source.
2. One module knows the layout. Moving the root later is an edit here, not a
   search across the codebase.

The root defaults to ``<project>/data`` - deliberately inside the project, so
the state stays inspectable by a human - and honours ``MUHARRAQI_DATA_DIR`` for
anyone who wants it elsewhere.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

__all__ = ["DATA_DIR_ENV_VAR", "DataPaths", "resolve_paths"]

DATA_DIR_ENV_VAR = "MUHARRAQI_DATA_DIR"


def _project_root() -> Path:
    # src/muharraqi/config/paths.py -> project root is four levels up.
    return Path(__file__).resolve().parents[3]


@dataclass(frozen=True, slots=True)
class DataPaths:
    """Every location the program may write to."""

    root: Path

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def settings_file(self) -> Path:
        """Non-secret configuration. Safe to commit or share."""
        return self.config_dir / "settings.json"

    @property
    def secrets_file(self) -> Path:
        """API keys only, kept apart so settings can be shared freely."""
        return self.config_dir / "secrets.json"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def log_file(self) -> Path:
        return self.logs_dir / "muharraqi.log"

    @property
    def state_dir(self) -> Path:
        """Runtime state: memory stores, journals, catalogues (later steps)."""
        return self.root / "state"

    def ensure(self) -> DataPaths:
        """Create the directory tree. Idempotent."""
        for directory in (self.config_dir, self.logs_dir, self.state_dir):
            directory.mkdir(parents=True, exist_ok=True)
        return self


def resolve_paths(root: Path | str | None = None) -> DataPaths:
    """Resolve the data root: explicit argument, then env var, then default."""
    if root is not None:
        return DataPaths(Path(root).expanduser().resolve())
    from_env = os.environ.get(DATA_DIR_ENV_VAR)
    if from_env:
        return DataPaths(Path(from_env).expanduser().resolve())
    return DataPaths(_project_root() / "data")
