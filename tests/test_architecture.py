"""Executable architecture rules.

A dependency rule that lives only in a document is a suggestion. These tests
parse the source and fail the build when an import points the wrong way, so the
structure cannot quietly rot as the system grows.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from muharraqi.adapters.audio.offline import CapturingSink, SilentSource
from muharraqi.adapters.presenter.console import ConsolePresenter, RecordingPresenter
from muharraqi.adapters.realtime.scripted import ScriptedClient
from muharraqi.core.ports import (
    AudioSink,
    AudioSource,
    Presenter,
    RealtimeClient,
)

SOURCE_ROOT = Path(__file__).resolve().parent.parent / "src" / "muharraqi"

#: Inner layers must never name an outer one.
FORBIDDEN_IMPORTS = {
    "core": ("muharraqi.adapters", "muharraqi.app", "muharraqi.kernel", "muharraqi.tools"),
    "kernel": ("muharraqi.adapters", "muharraqi.app"),
    "tools": ("muharraqi.adapters", "muharraqi.app"),
    # Memory is a leaf store: readable by kernel and tools, never reaching out.
    "memory": ("muharraqi.adapters", "muharraqi.app", "muharraqi.kernel", "muharraqi.tools"),
}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
    return found


@pytest.mark.parametrize("layer", sorted(FORBIDDEN_IMPORTS))
def test_imports_point_inward(layer: str) -> None:
    forbidden = FORBIDDEN_IMPORTS[layer]
    violations: list[str] = []

    for source_file in (SOURCE_ROOT / layer).rglob("*.py"):
        for module in _imported_modules(source_file):
            if module.startswith(forbidden):
                relative = source_file.relative_to(SOURCE_ROOT.parent)
                violations.append(f"{relative} imports {module}")

    assert not violations, (
        f"{layer}/ must not depend on outer layers:\n  " + "\n  ".join(violations)
    )


def test_the_core_depends_on_nothing_but_the_standard_library() -> None:
    """The domain stays portable: no vendor SDK may leak into it."""
    third_party = {"google", "sounddevice", "numpy", "psutil", "fastapi", "requests"}
    offenders: list[str] = []

    for source_file in (SOURCE_ROOT / "core").rglob("*.py"):
        for module in _imported_modules(source_file):
            if module.split(".")[0] in third_party:
                offenders.append(f"{source_file.name} imports {module}")

    assert not offenders, "core/ must stay dependency-free:\n  " + "\n  ".join(offenders)


def test_the_composition_root_is_the_only_place_that_wires_both_halves() -> None:
    """Exactly one module may know about kernel and adapters at once."""
    wiring: list[str] = []

    for source_file in SOURCE_ROOT.rglob("*.py"):
        layer = source_file.relative_to(SOURCE_ROOT).parts[0]
        if layer == "app":
            continue
        modules = _imported_modules(source_file)
        touches_kernel = any(m.startswith("muharraqi.kernel") for m in modules)
        touches_adapters = any(m.startswith("muharraqi.adapters") for m in modules)
        if touches_kernel and touches_adapters:
            wiring.append(str(source_file.relative_to(SOURCE_ROOT)))

    assert not wiring, "only app/ may wire kernel to adapters, but so does: " + ", ".join(wiring)


def test_adapters_satisfy_the_ports_they_claim() -> None:
    """Structural typing is only useful if something checks it."""
    assert isinstance(ScriptedClient([]), RealtimeClient)
    assert isinstance(SilentSource(), AudioSource)
    assert isinstance(CapturingSink(), AudioSink)
    assert isinstance(ConsolePresenter(), Presenter)
    assert isinstance(RecordingPresenter(), Presenter)


def test_every_module_parses() -> None:
    """A syntax error anywhere fails here rather than at 3am in production."""
    for source_file in SOURCE_ROOT.rglob("*.py"):
        ast.parse(source_file.read_text(encoding="utf-8"), filename=str(source_file))
