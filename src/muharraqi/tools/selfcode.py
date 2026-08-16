"""The substrate every self-modification tool stands on.

One module owns the dangerous mechanics so each tool above it stays simple
and every safety rule exists exactly once:

* **The boundary.** Only ``.py`` files under ``src/`` and ``tests/`` of this
  project are touchable. Secrets (``.env``, ``secrets.json``), dotfiles,
  ``.git``, and anything outside the tree are refused by construction.
* **The airlock.** Every change is backup -> write -> compile-check ->
  (rollback on failure). A change that does not parse never survives, and
  the previous version of every touched file is kept on disk.
* **The truth about restarts.** Python keeps loaded modules in memory; a
  changed file whose module is imported does nothing until relaunch. The
  helpers here say so instead of letting a tool imply the change is live.

The project root is an injectable seam, so the entire test suite exercises
these mechanics against scratch trees and never against the real source.
"""

from __future__ import annotations

import shutil
import sys
from datetime import datetime
from pathlib import Path

from muharraqi.config.paths import resolve_paths

__all__ = [
    "SelfCodeError",
    "apply_change",
    "guarded_path",
    "loaded_module_for",
    "project_root",
    "spine_check",
]

#: File names that must never be touched, whatever the path says.
_FORBIDDEN_NAMES = {".env", "secrets.json", "settings.json"}


class SelfCodeError(Exception):
    """One honest, speakable sentence about why a self-change was refused."""


def project_root() -> Path:
    """The project tree self-modification is confined to. Injectable seam."""
    import muharraqi

    return Path(muharraqi.__file__).resolve().parents[2]


def _backup_dir() -> Path:
    return resolve_paths().state_dir / "self_edit_backups"


def guarded_path(spoken: str, *, must_exist: bool) -> Path:
    """Resolve a path the model asked about, enforcing every boundary rule.

    Accepts absolute paths inside the tree or paths relative to the project
    root. Raises :class:`SelfCodeError` with the reason on any refusal.
    """
    root = project_root().resolve()
    raw = Path(spoken.strip())
    candidate = (raw if raw.is_absolute() else root / raw).resolve()

    if not candidate.is_relative_to(root):
        raise SelfCodeError(
            f"{spoken!r} is outside the project tree - I only touch my own code."
        )
    relative = candidate.relative_to(root)
    if not relative.parts or relative.parts[0] not in ("src", "tests"):
        raise SelfCodeError(
            f"{spoken!r} is not under src/ or tests/ - the only areas I edit."
        )
    if candidate.name in _FORBIDDEN_NAMES or "secret" in candidate.name.lower():
        raise SelfCodeError(f"I never touch {candidate.name} - that is where secrets live.")
    if any(part.startswith(".") for part in relative.parts):
        raise SelfCodeError(f"{spoken!r} is a hidden/dotted path - refused.")
    if candidate.suffix != ".py":
        raise SelfCodeError("I only edit .py source files.")
    if must_exist and not candidate.is_file():
        raise SelfCodeError(f"There is no file at {relative.as_posix()!r}.")
    return candidate


def _backup(path: Path) -> Path | None:
    """Copy the current content aside; ``None`` when the file is new."""
    if not path.is_file():
        return None
    root = project_root().resolve()
    flat = "__".join(path.relative_to(root).parts)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target = _backup_dir() / f"{stamp}__{flat}"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, target)
    return target


def latest_backup(path: Path) -> Path | None:
    """The most recent backup of one file, if any exists."""
    root = project_root().resolve()
    flat = "__".join(path.relative_to(root).parts)
    folder = _backup_dir()
    if not folder.is_dir():
        return None
    matches = sorted(folder.glob(f"*__{flat}"))
    return matches[-1] if matches else None


def apply_change(path: Path, new_source: str) -> str:
    """Backup -> write -> compile-check -> rollback on failure.

    Returns a short honest note about what happened (including whether a
    restart is needed). Raises :class:`SelfCodeError` when the new source
    does not compile - with the original content already restored.
    """
    backup = _backup(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(new_source, encoding="utf-8")
    try:
        compile(new_source, str(path), "exec")
    except SyntaxError as exc:
        # The airlock: restore before reporting, so a broken edit never lives.
        if backup is not None:
            shutil.copy2(backup, path)
        else:
            path.unlink(missing_ok=True)
        raise SelfCodeError(
            f"the new code does not compile (line {exc.lineno}: {exc.msg}) - "
            "I rolled the file back, nothing changed"
        ) from exc

    module = loaded_module_for(path)
    if module:
        return f"applied; {module} is currently loaded, so a restart is needed to take effect"
    return "applied; the module is not loaded, it takes effect on next use"


def loaded_module_for(path: Path) -> str | None:
    """The dotted module name if this file's module is imported right now."""
    try:
        root = project_root().resolve()
        relative = path.resolve().relative_to(root)
    except (ValueError, OSError):
        return None
    if relative.parts[:1] != ("src",):
        return None
    dotted_parts = relative.parts[1:]  # drop 'src'
    dotted = ".".join(dotted_parts)[: -len(".py")]
    if dotted.endswith(".__init__"):
        dotted = dotted[: -len(".__init__")]
    return dotted if dotted in sys.modules else None


def spine_check() -> list[str]:
    """Parse every source file in the tree; the list of broken ones.

    Empty means the spine is intact and a restart cannot brick the assistant.
    """
    root = project_root()
    broken: list[str] = []
    for folder in ("src", "tests"):
        base = root / folder
        if not base.is_dir():
            continue
        for source_file in base.rglob("*.py"):
            try:
                compile(source_file.read_text(encoding="utf-8"), str(source_file), "exec")
            except SyntaxError as exc:
                relative = source_file.relative_to(root).as_posix()
                broken.append(f"{relative} (line {exc.lineno}: {exc.msg})")
            except OSError as exc:
                broken.append(f"{source_file.name} (unreadable: {exc})")
    return broken
