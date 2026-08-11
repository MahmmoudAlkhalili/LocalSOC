"""Direct computer control: type text, press hotkeys, click, scroll.

These are *blind* hands - the tool presses keys and moves the mouse but does
not see the screen, so it excels at hotkey-driven actions (Ctrl+S, Alt+Tab,
typing into the focused window) and is deliberately cautious about clicking
coordinates. Pair it with screen_process when the assistant needs to see
before it acts.

Needs the ``control`` extra (pyautogui). Absent, it says so rather than
pretending the key was pressed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_INSTALL_HINT = (
    "Direct control is unavailable. Install it with: pip install -e .[control]"
)


def _import_pyautogui() -> Any:
    import pyautogui

    # A raised corner is pyautogui's own abort gesture; disabling it means a
    # scripted action cannot be cancelled by flinging the mouse, which for a
    # deliberate assistant action is what we want.
    pyautogui.FAILSAFE = False
    return pyautogui


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "type, hotkey, press, click, or scroll.",
        },
        "text": {"type": "STRING", "description": "Text to type (for type)."},
        "keys": {
            "type": "STRING",
            "description": "Keys for hotkey/press, e.g. 'ctrl+s' or 'enter'.",
        },
        "amount": {"type": "NUMBER", "description": "Scroll amount; positive is up."},
    },
    "required": ["action"],
}


@tool(
    name="computer_control",
    description=(
        "Directly control the keyboard and mouse: type text into the focused "
        "window, press a hotkey (like ctrl+s or alt+tab), press a single key, "
        "click where the mouse is, or scroll. Use for keyboard-driven actions "
        "in whatever app is in front. It cannot see the screen - use "
        "screen_process first when you need to look."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def computer_control(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()

    try:
        pyautogui = _import_pyautogui()
    except ImportError:
        return ToolResult.failure(_INSTALL_HINT)

    try:
        if action == "type":
            text = str(arguments.get("text") or "")
            if not text:
                return ToolResult.failure("Nothing to type.")
            pyautogui.typewrite(text, interval=0.01)
            return ToolResult.ok(f"Typed {len(text)} character(s).")

        if action in {"hotkey", "press"}:
            keys = str(arguments.get("keys") or "").strip().lower()
            if not keys:
                return ToolResult.failure(f"{action} needs keys, e.g. 'ctrl+s'.")
            parts = [part.strip() for part in keys.replace("+", " ").split() if part.strip()]
            if action == "hotkey" and len(parts) > 1:
                pyautogui.hotkey(*parts)
            else:
                for part in parts:
                    pyautogui.press(part)
            return ToolResult.ok(f"Pressed {keys}.")

        if action == "click":
            pyautogui.click()
            return ToolResult.ok("Clicked.")

        if action == "scroll":
            try:
                amount = int(float(arguments.get("amount", 300)))
            except (TypeError, ValueError):
                amount = 300
            pyautogui.scroll(amount)
            return ToolResult.ok(f"Scrolled {'up' if amount >= 0 else 'down'}.")

        return ToolResult.failure(
            f"Unknown action {action!r}. Use type, hotkey, press, click, or scroll."
        )
    except Exception as exc:  # noqa: BLE001 - an input-injection failure is one honest answer
        return ToolResult.failure(f"The control action failed: {exc}")
