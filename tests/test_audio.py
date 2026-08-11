"""Framing arithmetic. Wrong numbers here mean distorted or clipped audio."""

from __future__ import annotations

import pytest

from muharraqi.core.audio import (
    INTERRUPT_LATENCY_MS,
    MICROPHONE_FORMAT,
    SPEAKER_FORMAT,
    AudioFormat,
    iter_frames,
)


def test_wire_formats_match_the_protocol() -> None:
    assert MICROPHONE_FORMAT.sample_rate == 16_000
    assert SPEAKER_FORMAT.sample_rate == 24_000
    for fmt in (MICROPHONE_FORMAT, SPEAKER_FORMAT):
        assert fmt.channels == 1
        assert fmt.sample_width_bytes == 2


def test_mime_type_advertises_the_rate() -> None:
    assert MICROPHONE_FORMAT.mime_type() == "audio/pcm;rate=16000"


def test_interrupt_slice_is_50ms_of_speaker_audio() -> None:
    # 24000 Hz * 2 bytes * 0.05 s = 2400 bytes.
    assert SPEAKER_FORMAT.bytes_for_duration(INTERRUPT_LATENCY_MS) == 2400


def test_slice_sizes_are_frame_aligned() -> None:
    stereo = AudioFormat(sample_rate=44_100, channels=2)
    for milliseconds in (1, 7, 13, 50, 137):
        assert stereo.bytes_for_duration(milliseconds) % stereo.frame_bytes == 0


def test_duration_round_trips() -> None:
    byte_count = SPEAKER_FORMAT.bytes_for_duration(50)
    assert SPEAKER_FORMAT.duration_ms(byte_count) == pytest.approx(50.0)


def test_iter_frames_preserves_every_byte() -> None:
    payload = bytes(range(256)) * 4
    chunks = list(iter_frames(payload, 100))
    assert b"".join(chunks) == payload
    assert all(len(chunk) <= 100 for chunk in chunks)
    assert len(chunks[-1]) == len(payload) % 100 or len(chunks[-1]) == 100


def test_iter_frames_rejects_a_nonsense_size() -> None:
    with pytest.raises(ValueError):
        list(iter_frames(b"abc", 0))


def test_format_validates_its_arguments() -> None:
    with pytest.raises(ValueError):
        AudioFormat(sample_rate=0)
    with pytest.raises(ValueError):
        AudioFormat(sample_rate=16_000, channels=0)
