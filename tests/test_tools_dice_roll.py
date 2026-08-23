"""The ``dice_roll`` slice: a six-sided die that never speaks an impossible face.

The body is called directly (the @tool decorator returns it unchanged) with the
``_roll`` seam monkeypatched where a fixed outcome is needed, so the tests are
deterministic except for the one that proves the real source is actually used.
"""

from __future__ import annotations

import re

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.context import ToolContext
from muharraqi.tools.dice_roll import tool as dice_module
from muharraqi.tools.dice_roll.tool import HIGHEST_FACE, LOWEST_FACE, dice_roll
from muharraqi.tools.registry import ToolRegistry


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


def _spoken_face(text: str) -> int:
    match = re.fullmatch(r"You rolled a (\d)\.", text)
    assert match is not None, f"unexpected wording: {text!r}"
    return int(match.group(1))


def test_a_roll_is_a_face_of_a_six_sided_die() -> None:
    result = dice_roll({}, _context())

    assert not result.failed
    assert not result.silent
    assert LOWEST_FACE <= _spoken_face(result.text) <= HIGHEST_FACE


def test_repeated_rolls_stay_on_the_die_and_actually_vary() -> None:
    faces = {_spoken_face(dice_roll({}, _context()).text) for _ in range(200)}

    assert faces <= set(range(LOWEST_FACE, HIGHEST_FACE + 1))
    # 200 identical rolls from a fair die has probability 6 * (1/6)**200: if
    # this ever fails, the randomness source is broken, not the test.
    assert len(faces) > 1


def test_the_spoken_face_is_the_rolled_face(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dice_module, "_roll", lambda: 3)

    result = dice_roll({}, _context())

    assert not result.failed
    assert result.text == "You rolled a 3."


def test_the_bounding_faces_are_reported_too(monkeypatch: pytest.MonkeyPatch) -> None:
    for face in (LOWEST_FACE, HIGHEST_FACE):
        monkeypatch.setattr(dice_module, "_roll", lambda face=face: face)
        result = dice_roll({}, _context())
        assert not result.failed
        assert _spoken_face(result.text) == face


def test_no_randomness_source_is_an_honest_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_entropy() -> int:
        raise NotImplementedError("no suitable source of randomness")

    monkeypatch.setattr(dice_module, "_roll", no_entropy)

    result = dice_roll({}, _context())

    assert result.failed
    assert "randomness" in result.text
    assert "rolled" not in result.text


def test_a_value_off_the_die_is_refused_not_spoken(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dice_module, "_roll", lambda: 7)

    result = dice_roll({}, _context())

    assert result.failed
    assert "7" in result.text
    assert "rolled" not in result.text


def test_dice_roll_is_discovered_with_no_parameter_schema() -> None:
    registry = ToolRegistry()
    assert registry.discover() == []
    assert "dice_roll" in registry

    registered = registry.get("dice_roll")
    assert registered is not None
    assert registered.handler is dice_roll

    declaration = registered.spec.declaration()
    # A no-argument tool must omit ``parameters`` entirely; an empty object
    # schema makes the realtime API close the socket.
    assert "parameters" not in declaration
    assert "1" in declaration["description"] and "6" in declaration["description"]
