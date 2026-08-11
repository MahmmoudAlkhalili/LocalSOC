"""Process setup that must happen before anything else runs.

Logging goes through the standard library to a console handler plus a rotating
file handler. The old system tee'd ``print`` into a hand-rolled log file that
grew unbounded and lied about state when stdout was redirected; a rotating
handler is the boring, correct version of that idea.
"""

from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

__all__ = ["configure_logging"]

_LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_MAX_LOG_BYTES = 2_000_000
_BACKUP_COUNT = 3


def configure_logging(
    *,
    level: str = "INFO",
    log_file: Path | None = None,
    console: bool = True,
) -> None:
    """Install handlers on the root logger. Safe to call more than once."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Replace our own handlers rather than stacking duplicates on re-entry.
    for handler in list(root.handlers):
        if getattr(handler, "_muharraqi", False):
            root.removeHandler(handler)
            handler.close()

    formatter = logging.Formatter(_LOG_FORMAT)

    if console:
        # Logs go to stderr so they never interleave with the conversation
        # transcript the presenter writes to stdout.
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        stream_handler._muharraqi = True  # type: ignore[attr-defined]
        root.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=_MAX_LOG_BYTES,
            backupCount=_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        file_handler._muharraqi = True  # type: ignore[attr-defined]
        root.addHandler(file_handler)
