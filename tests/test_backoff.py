"""Reconnect timing. Deterministic: no test here ever sleeps."""

from __future__ import annotations

import random

import pytest

from muharraqi.kernel.backoff import Backoff, BackoffPolicy


def test_delays_grow_exponentially_then_flatten_at_the_ceiling() -> None:
    policy = BackoffPolicy(initial_seconds=1.0, max_seconds=8.0, multiplier=2.0)
    assert [policy.base_delay(n) for n in range(1, 7)] == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]


def test_without_jitter_the_schedule_is_exact() -> None:
    backoff = Backoff(BackoffPolicy(initial_seconds=0.5, max_seconds=4.0, jitter_ratio=0.0))
    assert [backoff.next_delay() for _ in range(4)] == [0.5, 1.0, 2.0, 4.0]


def test_jitter_stays_within_its_band_and_under_the_ceiling() -> None:
    policy = BackoffPolicy(initial_seconds=1.0, max_seconds=10.0, jitter_ratio=0.25)
    backoff = Backoff(policy, random_source=random.Random(1234))
    for attempt in range(1, 8):
        delay = backoff.next_delay()
        base = policy.base_delay(attempt)
        assert abs(delay - base) <= base * 0.25 + 1e-9
        assert 0.0 <= delay <= policy.max_seconds


def test_reset_restarts_the_streak() -> None:
    """A connection that proved healthy must not inherit an old long delay."""
    backoff = Backoff(BackoffPolicy(initial_seconds=1.0, jitter_ratio=0.0))
    for _ in range(5):
        backoff.next_delay()
    assert backoff.attempt == 5

    backoff.reset()
    assert backoff.attempt == 0
    assert backoff.next_delay() == 1.0


def test_policies_validate_themselves() -> None:
    with pytest.raises(ValueError):
        BackoffPolicy(initial_seconds=0)
    with pytest.raises(ValueError):
        BackoffPolicy(initial_seconds=5.0, max_seconds=1.0)
    with pytest.raises(ValueError):
        BackoffPolicy(multiplier=0.5)
    with pytest.raises(ValueError):
        BackoffPolicy(jitter_ratio=1.0)
