"""Diagnose why the assistant cannot hear the user.

Reports the input-device roster, which one is the default, and - the part
that actually settles arguments - a short live capture that says whether the
microphone is delivering signal or silence.
"""

from __future__ import annotations

from array import array
from collections.abc import Mapping
from typing import Any

from muharraqi.core.audio import MICROPHONE_FORMAT
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_PROBE_SECONDS = 0.4
#: Below this peak (of full scale) a capture counts as silence: real rooms
#: give at least this much noise floor through a working microphone.
_SILENCE_THRESHOLD = 0.005

_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "probe": {
            "type": "BOOLEAN",
            "description": "Also capture ~0.4s of audio and report the level. Default true.",
        },
    },
}


def _probe_level(sounddevice: Any) -> str:
    """Capture briefly and report signal vs silence, or why it failed."""
    frames = int(MICROPHONE_FORMAT.sample_rate * _PROBE_SECONDS)
    try:
        with sounddevice.RawInputStream(
            samplerate=MICROPHONE_FORMAT.sample_rate,
            channels=1,
            dtype="int16",
        ) as stream:
            raw, _overflowed = stream.read(frames)
    except Exception as exc:  # noqa: BLE001 - the failure IS the diagnosis
        return f"live capture FAILED: {exc}"

    samples = array("h", bytes(raw))
    peak = max((abs(sample) for sample in samples), default=0) / 32768.0
    if peak < _SILENCE_THRESHOLD:
        return (
            f"live capture heard silence during a {_PROBE_SECONDS:.1f}s probe (peak "
            f"{peak * 100:.2f}% of full scale). That is NORMAL if nobody was speaking "
            "at that instant - in push-to-talk mode the user only speaks while holding "
            "the key. Only if they were speaking does it mean the microphone is muted, "
            "disconnected, or blocked by Windows privacy settings "
            "(Settings > Privacy > Microphone). Do not claim a fault you did not verify"
        )
    return (
        f"live capture shows signal (peak {peak * 100:.0f}% of full scale) - "
        "the microphone works"
    )


@tool(
    name="mic_check",
    description=(
        "Diagnose the microphone: list this machine's input devices, name the "
        "default one, and capture a short sample to say whether it delivers "
        "real signal or silence. Use when the user says you cannot hear them, "
        "asks which microphone is in use, or voice input seems dead."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def mic_check(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    try:
        import sounddevice
    except ImportError:
        return ToolResult.failure(
            "The audio backend is not installed (pip install -e .[live]), so I "
            "cannot inspect microphones. The browser 🎤 button still works - it "
            "uses the browser's own microphone."
        )

    try:
        devices = sounddevice.query_devices()
        inputs = [
            (index, device)
            for index, device in enumerate(devices)
            if device.get("max_input_channels", 0) > 0
        ]
        default_index = sounddevice.default.device[0]
    except Exception as exc:  # noqa: BLE001 - a broken audio stack is the finding itself
        return ToolResult.failure(f"Could not query audio devices: {exc}")

    if not inputs:
        return ToolResult.failure(
            "Windows reports NO input devices at all - no microphone is "
            "connected or enabled."
        )

    names = []
    for index, device in inputs:
        marker = " (default)" if index == default_index else ""
        names.append(f"{device.get('name', f'device {index}')}{marker}")

    parts = [f"{len(inputs)} input device(s): " + "; ".join(names)]

    if arguments.get("probe") is not False:
        parts.append(_probe_level(sounddevice))

    return ToolResult.ok(". ".join(parts) + ".")
