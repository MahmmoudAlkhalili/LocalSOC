"""Control the computer's settings: volume, brightness, Wi-Fi, lock, mute.

Each capability degrades on its own: volume needs ``pycaw``, brightness needs
``screen-brightness-control`` (the ``control`` extra), Wi-Fi and lock use
built-in Windows commands and always work. A missing library is reported for
that one action - it never takes the whole tool down, and it never pretends
to have changed something it could not.
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_INSTALL_HINT = "install the control extra: pip install -e .[control]"


def _endpoint_volume() -> Any:
    """The IAudioEndpointVolume interface, across pycaw API shapes.

    Newer pycaw returns an ``AudioDevice`` wrapper exposing the interface as an
    ``EndpointVolume`` property; older pycaw returns a raw IMMDevice on which we
    must ``Activate`` and cast. Trying the property first handles the version
    installed here (where GetSpeakers has no ``.Activate``) and the classic
    path keeps older installs working.
    """
    from pycaw.pycaw import AudioUtilities

    speakers = AudioUtilities.GetSpeakers()
    endpoint = getattr(speakers, "EndpointVolume", None)
    if endpoint is not None:
        return endpoint

    from ctypes import cast

    from comtypes import CLSCTX_ALL, POINTER
    from pycaw.pycaw import IAudioEndpointVolume

    interface = speakers.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
    return cast(interface, POINTER(IAudioEndpointVolume))


def _set_volume(level: int) -> ToolResult:
    try:
        import comtypes  # noqa: F401
        import pycaw  # noqa: F401
    except ImportError:
        return ToolResult.failure(f"Volume control is unavailable - {_INSTALL_HINT}.")
    try:
        volume = _endpoint_volume()
        volume.SetMasterVolumeLevelScalar(max(0, min(100, level)) / 100.0, None)
    except Exception as exc:  # noqa: BLE001 - the audio stack failing is one honest answer
        return ToolResult.failure(f"Could not set the volume: {exc}")
    return ToolResult.ok(f"Volume set to {level} percent.")


def _set_brightness(level: int) -> ToolResult:
    try:
        import screen_brightness_control as sbc
    except ImportError:
        return ToolResult.failure(f"Brightness control is unavailable - {_INSTALL_HINT}.")
    try:
        sbc.set_brightness(max(0, min(100, level)))
    except Exception as exc:  # noqa: BLE001 - some displays refuse software brightness
        return ToolResult.failure(
            f"Could not set brightness: {exc}. Some external monitors do not "
            "allow software brightness control."
        )
    return ToolResult.ok(f"Brightness set to {level} percent.")


def _wifi(on: bool) -> ToolResult:
    state = "enabled" if on else "disabled"
    try:
        admin = "enable" if on else "disable"
        result = subprocess.run(
            ["netsh", "interface", "set", "interface", "Wi-Fi", f"admin={admin}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception as exc:  # noqa: BLE001 - netsh missing/blocked is one honest answer
        return ToolResult.failure(f"Could not change Wi-Fi: {exc}")
    if result.returncode != 0:
        return ToolResult.failure(
            "Could not change Wi-Fi - this usually needs administrator rights, "
            "or the adapter is not named 'Wi-Fi'."
        )
    return ToolResult.ok(f"Wi-Fi {state}.")


def _lock() -> ToolResult:
    try:
        subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"], timeout=10)
    except Exception as exc:  # noqa: BLE001
        return ToolResult.failure(f"Could not lock the screen: {exc}")
    return ToolResult.ok("Screen locked.")


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": "volume, brightness, wifi_on, wifi_off, or lock.",
        },
        "level": {
            "type": "NUMBER",
            "description": "0-100, for volume and brightness.",
        },
    },
    "required": ["action"],
}


@tool(
    name="computer_settings",
    description=(
        "Control this computer's settings: set volume or brightness (0-100), "
        "turn Wi-Fi on or off, or lock the screen. Use for any single "
        "system-control command like 'volume to 30', 'خفّض الإضاءة', 'turn off "
        "the wifi', or 'lock my screen'."
    ),
    parameters=_SCHEMA,
    timeout_seconds=20.0,
)
def computer_settings(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()

    if action in {"volume", "brightness"}:
        raw = arguments.get("level")
        if raw is None:
            return ToolResult.failure(f"{action} needs a level from 0 to 100.")
        try:
            level = int(float(raw))
        except (TypeError, ValueError):
            return ToolResult.failure(f"'level' must be a number, got {raw!r}.")
        return _set_volume(level) if action == "volume" else _set_brightness(level)

    if action == "wifi_on":
        return _wifi(True)
    if action == "wifi_off":
        return _wifi(False)
    if action == "lock":
        return _lock()

    return ToolResult.failure(
        f"Unknown action {action!r}. Use volume, brightness, wifi_on, "
        "wifi_off, or lock."
    )
