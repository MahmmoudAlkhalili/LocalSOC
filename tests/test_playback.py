"""Playback slicing - the mechanism that makes an interrupt feel instant."""

from __future__ import annotations

import asyncio

from muharraqi.core.audio import SPEAKER_FORMAT
from muharraqi.kernel.playback import PlaybackBuffer


def test_a_large_chunk_is_cut_into_50ms_slices() -> None:
    async def scenario() -> None:
        buffer = PlaybackBuffer(SPEAKER_FORMAT)
        one_second = b"\x00" * SPEAKER_FORMAT.bytes_per_second

        await buffer.feed(one_second)

        # One second of audio at 50 ms per slice is twenty slices.
        assert buffer.pending_slices == 20
        assert buffer.slice_bytes == 2400

    asyncio.run(scenario())


def test_slices_reassemble_into_the_original_audio() -> None:
    async def scenario() -> None:
        buffer = PlaybackBuffer(SPEAKER_FORMAT)
        payload = bytes(range(256)) * 40
        await buffer.feed(payload)

        collected = b""
        while buffer.pending_slices:
            chunk = await buffer.next_slice(timeout=0.1)
            assert chunk is not None
            collected += chunk
        assert collected == payload

    asyncio.run(scenario())


def test_clear_drops_everything_queued() -> None:
    """Interrupt policy: queued speech is stale the moment the user cuts in."""

    async def scenario() -> None:
        buffer = PlaybackBuffer(SPEAKER_FORMAT)
        await buffer.feed(b"\x00" * SPEAKER_FORMAT.bytes_per_second)
        assert buffer.pending_slices == 20

        dropped = buffer.clear()

        assert dropped == 20
        assert buffer.pending_slices == 0
        assert await buffer.next_slice(timeout=0.01) is None

    asyncio.run(scenario())


def test_silence_is_reported_as_a_timeout_not_a_hang() -> None:
    async def scenario() -> None:
        buffer = PlaybackBuffer(SPEAKER_FORMAT)
        assert await buffer.next_slice(timeout=0.01) is None

    asyncio.run(scenario())
