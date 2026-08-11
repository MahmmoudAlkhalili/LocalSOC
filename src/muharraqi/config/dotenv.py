"""A minimal ``.env`` reader.

Deliberately hand-rolled rather than pulling in ``python-dotenv``: the format we
actually use is a dozen lines of parsing, and the core of this project stays
dependency-free on purpose.

Values already present in the real environment always win, so a shell export
overrides the file rather than the other way round - the behaviour every other
tool in this space has, and the one that makes debugging predictable.
"""

from __future__ import annotations

import logging
from pathlib import Path

__all__ = ["find_dotenv", "load_dotenv", "parse_dotenv"]

_log = logging.getLogger(__name__)


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse ``KEY=value`` lines, ignoring comments and blanks."""
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, separator, value = line.partition("=")
        if not separator:
            continue
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        # Strip one matching pair of surrounding quotes, if present.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key] = value
    return values


def find_dotenv(start: Path | None = None) -> Path | None:
    """Locate a ``.env`` at the project root, or above the current directory."""
    candidates: list[Path] = []
    if start is not None:
        candidates.append(Path(start))
    else:
        # src/muharraqi/config/dotenv.py -> project root is four levels up.
        candidates.append(Path(__file__).resolve().parents[3] / ".env")
        candidates.append(Path.cwd() / ".env")

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_dotenv(path: Path | None = None) -> dict[str, str]:
    """Read a ``.env`` file. Returns an empty mapping when there is none.

    Never raises: a malformed or unreadable secrets file must not stop the
    program from starting and explaining itself.
    """
    location = path or find_dotenv()
    if location is None:
        return {}
    try:
        return parse_dotenv(location.read_text(encoding="utf-8"))
    except OSError as exc:
        _log.warning("could not read %s: %s", location, exc)
        return {}
