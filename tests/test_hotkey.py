"""The global push-to-talk hotkey adapter, against a fake keyboard library."""

from __future__ import annotations

import sys
import types

import pytest

from muharraqi.adapters import hotkey as hotkey_module
from muharraqi.adapters.hotkey import HotkeyListener, HotkeyUnavailable


class _FakeKeyboard:
    """Just enough of `keyboard`: is_pressed() answers from a set, hook()
    hands back the callback so a test can feed events."""

    def __init__(self) -> None:
        self.down: set[str] = set()
        self.callback = None
        self.unhooked = False

    def is_pressed(self, key: str) -> bool:
        return key in self.down

    def hook(self, callback):
        self.callback = callback
        return callback

    def unhook(self, handle) -> None:
        self.unhooked = True

    def event(self, key: str, down: bool) -> None:
        if down:
            self.down.add(key)
        else:
            self.down.discard(key)
        assert self.callback is not None
        self.callback(types.SimpleNamespace(name=key, event_type="down" if down else "up"))


@pytest.fixture()
def fake_keyboard(monkeypatch: pytest.MonkeyPatch) -> _FakeKeyboard:
    fake = _FakeKeyboard()
    monkeypatch.setitem(sys.modules, "keyboard", fake)  # type: ignore[arg-type]
    return fake


def test_the_combo_reports_one_press_and_one_release(fake_keyboard: _FakeKeyboard) -> None:
    events: list[str] = []
    listener = HotkeyListener(
        "ctrl+alt", lambda: events.append("press"), lambda: events.append("release")
    )
    listener.start()

    fake_keyboard.event("ctrl", True)          # half the combo: nothing yet
    assert events == []
    fake_keyboard.event("alt", True)           # whole combo down: press
    fake_keyboard.event("alt", True)           # key repeat: no second press
    assert events == ["press"]
    fake_keyboard.event("ctrl", False)         # any key up: release
    assert events == ["press", "release"]
    fake_keyboard.event("alt", False)          # already released: nothing
    assert events == ["press", "release"]

    listener.stop()
    assert fake_keyboard.unhooked


def test_a_missing_keyboard_library_is_an_honest_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "keyboard", None)  # import raises ImportError
    listener = HotkeyListener("ctrl+alt", lambda: None, lambda: None)
    with pytest.raises(HotkeyUnavailable) as caught:
        listener.start()
    assert ".[ptt]" in str(caught.value)


def test_an_empty_combo_is_refused() -> None:
    with pytest.raises(ValueError):
        HotkeyListener("  ", lambda: None, lambda: None)


def test_the_module_exports_are_what_the_cli_imports() -> None:
    assert hotkey_module.__all__ == ["HotkeyListener", "HotkeyUnavailable"]
