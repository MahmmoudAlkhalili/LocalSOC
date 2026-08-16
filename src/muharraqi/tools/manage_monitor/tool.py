"""Manage the displays: power them off/on, set brightness per monitor.

Complements ``computer_settings`` (which owns volume and the overall
brightness slider): this tool addresses the monitors themselves - turn the
screens off when the owner walks away, wake them, and set brightness on ONE
monitor of several by index or name.

Power uses the classic Windows broadcast (``SC_MONITORPOWER``): every display
sleeps or wakes at once, no driver dependency. Brightness uses the same
``screen-brightness-control`` backend as computer_settings (the ``control``
extra) and degrades honestly without it.
"""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_HWND_BROADCAST = 0xFFFF
_WM_SYSCOMMAND = 0x0112
_SC_MONITORPOWER = 0xF170
_MOUSEEVENTF_MOVE = 0x0001


def _set_power(*, on: bool) -> None:
    """Sleep or wake every display. Injectable seam for tests."""
    import ctypes

    if not hasattr(ctypes, "windll"):
        raise OSError("display power control is only available on Windows")
    user32 = ctypes.windll.user32
    if on:
        # A synthetic input is the reliable wake; the broadcast alone is not.
        user32.mouse_event(_MOUSEEVENTF_MOVE, 1, 0, 0, 0)
        user32.mouse_event(_MOUSEEVENTF_MOVE, -1, 0, 0, 0)
        user32.SendMessageW(_HWND_BROADCAST, _WM_SYSCOMMAND, _SC_MONITORPOWER, -1)
    else:
        user32.SendMessageW(_HWND_BROADCAST, _WM_SYSCOMMAND, _SC_MONITORPOWER, 2)


def _list_monitors() -> list[str]:
    """Monitor names, in index order. Injectable seam for tests."""
    import screen_brightness_control as sbc

    return [str(name) for name in sbc.list_monitors()]


def _get_brightness(display: int | str | None) -> list[int]:
    """Current brightness level(s). Injectable seam for tests."""
    import screen_brightness_control as sbc

    values = sbc.get_brightness(display=display)
    return [int(v) for v in values if v is not None]


def _set_brightness(level: int, display: int | str | None) -> None:
    """Apply a brightness level. Injectable seam for tests."""
    import screen_brightness_control as sbc

    sbc.set_brightness(level, display=display)


def _resolve_display(monitor: str) -> int | str | None:
    """Turn a spoken monitor reference into what the backend expects.

    '' means all monitors; '1'/'2' are human one-based indexes; anything else
    matches a monitor name, falling back to the raw string.
    """
    if not monitor:
        return None
    if monitor.isdigit():
        return max(0, int(monitor) - 1)
    with contextlib.suppress(Exception):
        for name in _list_monitors():
            if monitor.lower() in name.lower():
                return name
    return monitor


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "'off' (screens sleep), 'on' (wake), 'brightness', or 'status'.",
        },
        "level": {
            "type": "INTEGER",
            "description": "Brightness percent 0-100, only for action='brightness'.",
        },
        "monitor": {
            "type": "STRING",
            "description": (
                "Which monitor: '1', '2', or a name. Empty means all monitors."
            ),
        },
    },
    "required": ["action"],
}


@tool(
    name="manage_monitor",
    description=(
        "Control the displays themselves: action='off' puts every screen to "
        "sleep (the PC keeps running), 'on' wakes them, 'brightness' sets a "
        "level 0-100 on one monitor or all, 'status' lists the monitors and "
        "their brightness. Use when the user says 'turn off the screen', "
        "'wake the display', or wants brightness on a specific monitor."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def manage_monitor(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    monitor = str(arguments.get("monitor") or "").strip()

    if action in ("off", "sleep"):
        try:
            _set_power(on=False)
        except Exception as exc:  # noqa: BLE001 - one honest answer
            return ToolResult.failure(f"Could not turn the displays off: {exc}")
        return ToolResult.ok("Displays are off. Any key or mouse move wakes them.")

    if action in ("on", "wake"):
        try:
            _set_power(on=True)
        except Exception as exc:  # noqa: BLE001 - one honest answer
            return ToolResult.failure(f"Could not wake the displays: {exc}")
        return ToolResult.ok("Displays are awake.")

    if action == "brightness":
        raw_level = arguments.get("level")
        if raw_level is None:
            return ToolResult.failure("Give me a brightness level between 0 and 100.")
        level = max(0, min(100, int(raw_level)))
        display = _resolve_display(monitor)
        try:
            _set_brightness(level, display)
        except ImportError:
            return ToolResult.failure(
                "Brightness control is unavailable. Install it with: "
                "pip install -e .[control]"
            )
        except Exception as exc:  # noqa: BLE001 - one honest answer
            return ToolResult.failure(f"Could not set brightness: {exc}")
        where = f"monitor {monitor}" if monitor else "all monitors"
        return ToolResult.ok(f"Brightness set to {level}% on {where}.")

    if action == "status":
        try:
            names = _list_monitors()
        except ImportError:
            return ToolResult.failure(
                "Monitor status is unavailable. Install it with: pip install -e .[control]"
            )
        except Exception as exc:  # noqa: BLE001 - one honest answer
            return ToolResult.failure(f"Could not read the monitors: {exc}")
        if not names:
            return ToolResult.ok("No controllable monitors were found.")
        lines: list[str] = []
        for position, name in enumerate(names, start=1):
            suffix = ""
            with contextlib.suppress(Exception):
                values = _get_brightness(name)
                if values:
                    suffix = f" at {values[0]}% brightness"
            lines.append(f"monitor {position}: {name}{suffix}")
        return ToolResult.ok("; ".join(lines) + ".")

    return ToolResult.failure(
        f"Unknown action {action!r}. Use 'off', 'on', 'brightness', or 'status'."
    )
