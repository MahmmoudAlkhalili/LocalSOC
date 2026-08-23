"""The ``coin_flip`` slice: a fair coin that never announces an impossible side.

The body is called directly (the @tool decorator returns it unchanged) with the
``_flip`` seam monkeypatched where a fixed outcome is needed, so the tests are
deterministic except for the one that proves the real source is actually used.
"""

from __future__ import annotations

import re

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.coin_flip import tool as coin_module
from muharraqi.tools.coin_flip.tool import HEADS, SIDES, TAILS, coin_flip
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


def _spoken_side(text: str) -> str:
    match = re.fullmatch(r"The coin landed on (\w+)\.", text)
    assert match is not None, f"unexpected wording: {text!r}"
    return match.group(1)


def test_a_flip_is_heads_or_tails() -> None:
    result = coin_flip({}, _context())

    assert not result.failed
    assert not result.silent
    assert _spoken_side(result.text) in SIDES


def test_repeated_flips_stay_on_the_coin_and_actually_vary() -> None:
    sides = {_spoken_side(coin_flip({}, _context()).text) for _ in range(200)}

    assert sides <= set(SIDES)
    # 200 identical flips from a fair coin has probability 2 * (1/2)**200: if
    # this ever fails, the randomness source is broken, not the test.
    assert sides == {HEADS, TAILS}


def test_the_spoken_side_is_the_flipped_side(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(coin_module, "_flip", lambda: HEADS)

    result = coin_flip({}, _context())

    assert not result.failed
    assert result.text == "The coin landed on heads."


def test_both_sides_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    for side in (HEADS, TAILS):
        monkeypatch.setattr(coin_module, "_flip", lambda side=side: side)
        result = coin_flip({}, _context())
        assert not result.failed
        assert _spoken_side(result.text) == side


def test_no_randomness_source_is_an_honest_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_entropy() -> str:
        raise NotImplementedError("no suitable source of randomness")

    monkeypatch.setattr(coin_module, "_flip", no_entropy)

    result = coin_flip({}, _context())

    assert result.failed
    assert "randomness" in result.text
    assert "landed" not in result.text


def test_a_value_off_the_coin_is_refused_not_spoken(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(coin_module, "_flip", lambda: "edge")

    result = coin_flip({}, _context())

    assert result.failed
    assert "edge" in result.text
    assert "landed" not in result.text


def test_coin_flip_is_discovered_with_no_parameter_schema() -> None:
    registry = ToolRegistry()
    assert registry.discover() == []
    assert "coin_flip" in registry

    registered = registry.get("coin_flip")
    assert registered is not None
    assert registered.handler is coin_flip

    declaration = registered.spec.declaration()
    # A no-argument tool must omit ``parameters`` entirely; an empty object
    # schema makes the realtime API close the socket.
    assert "parameters" not in declaration
    assert "heads" in declaration["description"] and "tails" in declaration["description"]
