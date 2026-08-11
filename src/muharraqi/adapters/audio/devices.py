"""Real microphone and speaker access via PortAudio (``sounddevice``).

The library is imported lazily so the rest of the system - and the whole test
suite - runs on a machine where it is not installed. A missing backend is
reported as a clear, actionable message rather than an ImportError traceback.

The bridge between PortAudio's callback thread and asyncio is the one subtle
part here: callbacks must never block and never touch loop objects directly, so
captured frames are handed over with ``call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from muharraqi.core.audio import MICROPHONE_FORMAT, SPEAKER_FORMAT, AudioFormat
from muharraqi.core.errors import ConfigurationError

__all__ = ["DeviceAudioSink", "DeviceAudioSource", "audio_backend_available"]

_log = logging.getLogger(__name__)

_INSTALL_HINT = (
    "Audio hardware support is not installed. Install it with:\n"
    "    pip install -e .[live]\n"
    "or run with --offline to use the scripted, hardware-free mode."
)


def _import_sounddevice() -> Any:
    try:
        import sounddevice
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ConfigurationError(_INSTALL_HINT) from exc
    return sounddevice


def audio_backend_available() -> bool:
    """True when real audio devices can be opened."""
    try:
        _import_sounddevice()
    except ConfigurationError:
        return False
    return True


class DeviceAudioSource:
    """Captures microphone audio as raw PCM."""

    def __init__(
        self,
        audio_format: AudioFormat = MICROPHONE_FORMAT,
        *,
        block_frames: int = 1024,
        device: str | int | None = None,
        queue_size: int = 64,
    ) -> None:
        self._format = audio_format
        self._block_frames = block_frames
        self._device = device
        self._queue_size = queue_size

    @property
    def format(self) -> AudioFormat:
        return self._format

    @asynccontextmanager
    async def stream(self) -> AsyncIterator[AsyncIterator[bytes]]:
        sounddevice = _import_sounddevice()
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=self._queue_size)

        def on_audio(indata: Any, _frames: int, _time: Any, status: Any) -> None:
            # Runs on PortAudio's thread: copy out, hand over, return at once.
            if status:
                _log.debug("input stream status: %s", status)
            payload = bytes(indata)

            def deliver() -> None:
                try:
                    queue.put_nowait(payload)
                except asyncio.QueueFull:
                    # Dropping the oldest frame beats unbounded latency growth
                    # when the uplink briefly stalls.
                    _log.debug("microphone queue full; dropping a frame")

            loop.call_soon_threadsafe(deliver)

        try:
            stream = sounddevice.RawInputStream(
                samplerate=self._format.sample_rate,
                channels=self._format.channels,
                dtype="int16",
                blocksize=self._block_frames,
                device=self._device,
                callback=on_audio,
            )
        except Exception as exc:
            raise ConfigurationError(
                f"Could not open the microphone: {exc}. "
                "Check that a recording device exists and that this program is "
                "permitted to use it."
            ) from exc

        async def frames() -> AsyncIterator[bytes]:
            while True:
                yield await queue.get()

        with stream:
            _log.info(
                "microphone open: %d Hz, %d channel(s)",
                self._format.sample_rate,
                self._format.channels,
            )
            yield frames()


class DeviceAudioSink:
    """Plays raw PCM through the default (or selected) output device."""

    def __init__(
        self,
        audio_format: AudioFormat = SPEAKER_FORMAT,
        *,
        block_frames: int = 1024,
        device: str | int | None = None,
    ) -> None:
        self._format = audio_format
        self._block_frames = block_frames
        self._device = device
        self._stream: Any | None = None

    @property
    def format(self) -> AudioFormat:
        return self._format

    @asynccontextmanager
    async def open(self) -> AsyncIterator[None]:
        sounddevice = _import_sounddevice()
        try:
            stream = sounddevice.RawOutputStream(
                samplerate=self._format.sample_rate,
                channels=self._format.channels,
                dtype="int16",
                blocksize=self._block_frames,
                device=self._device,
            )
        except Exception as exc:
            raise ConfigurationError(f"Could not open the speaker: {exc}") from exc

        stream.start()
        self._stream = stream
        try:
            yield
        finally:
            self._stream = None
            try:
                stream.stop()
                stream.close()
            except Exception:  # noqa: BLE001 - teardown must not mask the real error
                _log.debug("speaker teardown raised", exc_info=True)

    async def write(self, pcm: bytes) -> None:
        stream = self._stream
        if stream is None:
            return
        # The device write blocks until the buffer accepts the data, so it goes
        # to a worker thread rather than stalling the whole event loop.
        await asyncio.to_thread(stream.write, pcm)
