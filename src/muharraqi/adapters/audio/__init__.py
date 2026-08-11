"""Audio adapters: real devices, and offline stand-ins for them."""

from muharraqi.adapters.audio.devices import (
    DeviceAudioSink,
    DeviceAudioSource,
    audio_backend_available,
)
from muharraqi.adapters.audio.offline import CapturingSink, SilentSource

__all__ = [
    "CapturingSink",
    "DeviceAudioSink",
    "DeviceAudioSource",
    "SilentSource",
    "audio_backend_available",
]
