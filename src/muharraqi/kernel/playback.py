"""The speech playback queue.

The single design constraint: **an interrupt must silence the assistant within
one slice.** Synthesized speech arrives in large chunks - hand one straight to
a blocking device write and the assistant keeps talking for the rest of that
chunk no matter what the user does. So every arriving chunk is cut into
~50 ms slices on the way in, and an interrupt discards everything still queued.
"""

from __future__ import annotations

import asyncio

from muharraqi.core.audio import INTERRUPT_LATENCY_MS, AudioFormat, iter_frames

__all__ = ["PlaybackBuffer"]


class PlaybackBuffer:
    """A bounded queue of frame-aligned audio slices."""

    def __init__(
        self,
        audio_format: AudioFormat,
        *,
        slice_ms: int = INTERRUPT_LATENCY_MS,
        max_slices: int = 2048,
    ) -> None:
        self._format = audio_format
        self._slice_bytes = audio_format.bytes_for_duration(slice_ms)
        self._queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=max_slices)

    @property
    def slice_bytes(self) -> int:
        """Size of one playback slice, frame-aligned."""
        return self._slice_bytes

    @property
    def pending_slices(self) -> int:
        return self._queue.qsize()

    async def feed(self, pcm: bytes) -> None:
        """Cut a chunk into slices and enqueue them.

        Applies backpressure rather than dropping audio: if the queue is full
        the producer waits, because silently discarding speech mid-sentence is
        worse than briefly slowing the receive loop.
        """
        for chunk in iter_frames(pcm, self._slice_bytes):
            await self._queue.put(chunk)

    async def next_slice(self, timeout: float | None = None) -> bytes | None:
        """Wait for the next slice; ``None`` if the timeout elapses first.

        A timeout is how the player learns the assistant has stopped talking
        without needing a separate end-of-speech signal.

        Uses :func:`asyncio.timeout` rather than :func:`asyncio.wait_for`
        deliberately. ``wait_for`` wraps the awaitable in a *new task*, and
        cancelling the player through that extra layer - which happens on every
        session teardown - deadlocks against the task group waiting for it.
        ``asyncio.timeout`` is a cancellation scope on the current task, so
        teardown propagates straight through.
        """
        if timeout is None:
            return await self._queue.get()
        try:
            async with asyncio.timeout(timeout):
                return await self._queue.get()
        except TimeoutError:
            return None

    def clear(self) -> int:
        """Discard everything queued. Returns how many slices were dropped.

        Synchronous by design: an interrupt is handled on the event loop and
        must not yield control before the audio is gone.
        """
        dropped = 0
        while True:
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            dropped += 1
        return dropped
