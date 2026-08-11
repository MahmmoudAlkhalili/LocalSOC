"""Audio stand-ins that need no hardware.

These make the engine runnable and assertable with no microphone, no speaker,
and no device permissions - which is what lets the full conversation loop be
tested in CI and demonstrated on a machine with no audio at all.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from muharraqi.core.audio import MICROPHONE_FORMAT, SPEAKER_FORMAT, AudioFormat

__all__ = ["CapturingSink", "SilentSource"]


class SilentSource:
    """A microphone that emits digital silence at real-time pace.

    Paced rather than free-running on purpose: a source that yielded instantly
    would spin the uplink pump into a busy loop and starve everything else.
    """

    def __init__(
        self,
        audio_format: AudioFormat = MICROPHONE_FORMAT,
        *,
        block_frames: int = 1024,
        max_chunks: int | None = None,
    ) -> None:
        self._format = audio_format
        self._chunk = b"\x00" * (block_frames * audio_format.frame_bytes)
        self._interval = block_frames / audio_format.sample_rate
        self._max_chunks = max_chunks
        self.chunks_sent = 0

    @property
    def format(self) -> AudioFormat:
        return self._format

    @asynccontextmanager
    async def stream(self) -> AsyncIterator[AsyncIterator[bytes]]:
        async def frames() -> AsyncIterator[bytes]:
            while self._max_chunks is None or self.chunks_sent < self._max_chunks:
                await asyncio.sleep(self._interval)
                self.chunks_sent += 1
                yield self._chunk

        yield frames()


class CapturingSink:
    """A speaker that records what it was asked to play."""

    def __init__(self, audio_format: AudioFormat = SPEAKER_FORMAT) -> None:
        self._format = audio_format
        self.written: list[bytes] = []
        self.opened = False

    @property
    def format(self) -> AudioFormat:
        return self._format

    @property
    def total_bytes(self) -> int:
        return sum(len(chunk) for chunk in self.written)

    @asynccontextmanager
    async def open(self) -> AsyncIterator[None]:
        self.opened = True
        try:
            yield
        finally:
            self.opened = False

    async def write(self, pcm: bytes) -> None:
        self.written.append(pcm)
