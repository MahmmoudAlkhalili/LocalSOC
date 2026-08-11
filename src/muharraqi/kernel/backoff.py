"""Exponential backoff with jitter.

Pure and injectable: the random source is a constructor argument, so the whole
schedule is deterministic under test and no test ever sleeps.

Jitter matters here for a specific reason. Without it, a service outage makes
every client retry in lockstep and hammer the endpoint the instant it returns.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

__all__ = ["Backoff", "BackoffPolicy"]


@dataclass(frozen=True, slots=True)
class BackoffPolicy:
    """The shape of the retry curve."""

    initial_seconds: float = 1.0
    max_seconds: float = 60.0
    multiplier: float = 2.0
    jitter_ratio: float = 0.2

    def __post_init__(self) -> None:
        if self.initial_seconds <= 0:
            raise ValueError("initial_seconds must be positive")
        if self.max_seconds < self.initial_seconds:
            raise ValueError("max_seconds must be at least initial_seconds")
        if self.multiplier < 1.0:
            raise ValueError("multiplier must be at least 1.0")
        if not 0.0 <= self.jitter_ratio < 1.0:
            raise ValueError("jitter_ratio must be in [0.0, 1.0)")

    def base_delay(self, attempt: int) -> float:
        """The un-jittered delay before ``attempt`` (1 = the first retry)."""
        if attempt < 1:
            raise ValueError("attempt is 1-based")
        raw = self.initial_seconds * (self.multiplier ** (attempt - 1))
        return min(raw, self.max_seconds)


class Backoff:
    """Stateful retry counter over a :class:`BackoffPolicy`."""

    def __init__(
        self,
        policy: BackoffPolicy | None = None,
        *,
        random_source: random.Random | None = None,
    ) -> None:
        self._policy = policy or BackoffPolicy()
        self._random = random_source or random.Random()
        self._attempt = 0

    @property
    def attempt(self) -> int:
        """How many delays have been handed out since the last reset."""
        return self._attempt

    def next_delay(self) -> float:
        """Advance one step and return how long to wait."""
        self._attempt += 1
        base = self._policy.base_delay(self._attempt)
        if self._policy.jitter_ratio == 0.0:
            return base
        spread = base * self._policy.jitter_ratio
        jittered = base + self._random.uniform(-spread, spread)
        # Never wait longer than the ceiling, and never busy-loop at zero.
        return max(0.0, min(jittered, self._policy.max_seconds))

    def reset(self) -> None:
        """Forget the streak. Called once a connection proves healthy."""
        self._attempt = 0
