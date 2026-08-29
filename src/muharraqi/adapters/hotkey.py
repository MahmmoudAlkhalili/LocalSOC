"""A global push-to-talk hotkey: hold it to open the microphone, let go to send.

Uses the ``keyboard`` library (the ``ptt`` extra) for a system-wide hook, so
the key works whatever window is in front - the point of a voice assistant
is not having to find its window. The listener reports two transitions only:
the whole combination becoming held, and it ceasing to be held. Key events
arrive on the library's own thread; the callbacks must be thread-safe, and
the engine's ``press_to_talk`` / ``release_to_talk`` are.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

__all__ = ["HotkeyListener", "HotkeyUnavailable"]


class HotkeyUnavailable(RuntimeError):
    """The hook could not be installed; the message says what to do."""


class HotkeyListener:
    """Watches one key combination and reports held / released transitions."""

    def __init__(
        self,
        combo: str,
        on_press: Callable[[], None],
        on_release: Callable[[], None],
    ) -> None:
        self._keys = [part.strip().lower() for part in combo.split("+") if part.strip()]
        if not self._keys:
            raise ValueError("the hotkey combination is empty")
        self._on_press = on_press
        self._on_release = on_release
        self._held = False
        self._hook: Any = None
        self._keyboard: Any = None

    @property
    def combo(self) -> str:
        return "+".join(self._keys)

    def start(self) -> None:
        """Install the global hook. Raises :class:`HotkeyUnavailable` honestly."""
        try:
            import keyboard
        except ImportError as exc:
            raise HotkeyUnavailable(
                "push-to-talk needs the keyboard library: pip install -e .[ptt]"
            ) from exc
        self._keyboard = keyboard
        try:
            self._hook = keyboard.hook(self._on_event)
        except Exception as exc:
            raise HotkeyUnavailable(f"could not install the global hotkey hook: {exc}") from exc

    def stop(self) -> None:
        if self._keyboard is not None and self._hook is not None:
            with contextlib.suppress(Exception):  # nothing useful can be done at shutdown
                self._keyboard.unhook(self._hook)
        self._hook = None

    def _on_event(self, event: Any) -> None:
        """Every key event: recompute 'is the whole combo down?' and report
        only the moments that answer changes."""
        held = self._all_pressed()
        if held and not self._held:
            self._held = True
            self._on_press()
        elif not held and self._held:
            self._held = False
            self._on_release()

    def _all_pressed(self) -> bool:
        try:
            return all(self._keyboard.is_pressed(key) for key in self._keys)
        except Exception:  # noqa: BLE001 - an unknown key name must not crash the hook
            return False
