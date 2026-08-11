"""Audio value objects and framing arithmetic.

Sample rates are a domain fact of the realtime protocol, not an adapter detail:
the microphone streams up at one rate and synthesized speech comes back at
another. Encoding that asymmetry once, here, keeps every ``* 2`` and
``/ 24000`` out of the rest of the codebase.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

__all__ = [
    "INTERRUPT_LATENCY_MS",
    "MICROPHONE_FORMAT",
    "SPEAKER_FORMAT",
    "AudioFormat",
    "iter_frames",
]

# How much already-queued speech may still play after the user cuts in. The
# playback queue holds slices of this duration, so an interrupt can discard
# everything downstream of the current slice and silence follows within one
# slice. Larger values save CPU; smaller values make barge-in feel instant.
INTERRUPT_LATENCY_MS = 50


@dataclass(frozen=True, slots=True)
class AudioFormat:
    """A PCM stream description, plus the arithmetic that depends on it."""

    sample_rate: int
    channels: int = 1
    sample_width_bytes: int = 2  # signed 16-bit little-endian

    def __post_init__(self) -> None:
        if self.sample_rate <= 0:
            raise ValueError("sample_rate must be positive")
        if self.channels <= 0:
            raise ValueError("channels must be positive")
        if self.sample_width_bytes <= 0:
            raise ValueError("sample_width_bytes must be positive")

    @property
    def frame_bytes(self) -> int:
        """Bytes in one sample across all channels. Never split inside one."""
        return self.channels * self.sample_width_bytes

    @property
    def bytes_per_second(self) -> int:
        return self.sample_rate * self.frame_bytes

    def bytes_for_duration(self, milliseconds: float) -> int:
        """Frame-aligned byte count spanning ``milliseconds`` of audio."""
        raw = int(self.bytes_per_second * milliseconds / 1000.0)
        aligned = raw - (raw % self.frame_bytes)
        return max(self.frame_bytes, aligned)

    def duration_ms(self, byte_count: int) -> float:
        return byte_count * 1000.0 / self.bytes_per_second

    def mime_type(self) -> str:
        """The wire description realtime speech APIs expect for raw PCM."""
        return f"audio/pcm;rate={self.sample_rate}"


# Fixed by the realtime speech protocol: 16 kHz up, 24 kHz down, mono, s16le.
MICROPHONE_FORMAT = AudioFormat(sample_rate=16_000)
SPEAKER_FORMAT = AudioFormat(sample_rate=24_000)


def iter_frames(payload: bytes, chunk_bytes: int) -> Iterator[bytes]:
    """Split ``payload`` into chunks of at most ``chunk_bytes``.

    The caller supplies a frame-aligned ``chunk_bytes`` (see
    :meth:`AudioFormat.bytes_for_duration`); a trailing partial chunk is
    yielded as-is so no audio is ever dropped.
    """
    if chunk_bytes <= 0:
        raise ValueError("chunk_bytes must be positive")
    for start in range(0, len(payload), chunk_bytes):
        yield payload[start : start + chunk_bytes]
