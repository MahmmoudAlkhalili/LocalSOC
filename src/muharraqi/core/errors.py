"""The error taxonomy the supervisor uses to decide what to do next.

The distinction that matters operationally is *transient* versus *fatal*: a
dropped socket should be retried forever, a rejected API key should stop the
process and tell the user plainly. Collapsing the two is how an assistant ends
up silently reconnect-looping against a credential it will never be granted.
"""

from __future__ import annotations


class MuharraqiError(Exception):
    """Base class for every error this system raises deliberately."""


class ConfigurationError(MuharraqiError):
    """Settings are missing or malformed. Fatal until a human fixes them."""


class TransientSessionError(MuharraqiError):
    """The session failed in a way that a reconnect can plausibly repair.

    Network blips, idle timeouts, server-side resets. The supervisor retries
    these with exponential backoff, indefinitely.
    """


class FatalSessionError(MuharraqiError):
    """The session failed in a way reconnecting cannot repair.

    Invalid credentials, a rejected model name, a malformed tool schema.
    Retrying only hides the real problem, so the supervisor stops and reports.
    """


class StaleResumptionError(TransientSessionError):
    """The server rejected our session-resumption handle.

    Recoverable, but only by dropping the handle and reconnecting cold - so it
    carries its own type rather than being guessed at from a message string.
    """
