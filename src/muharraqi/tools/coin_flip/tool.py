"""Flip a coin.

A deliberately small slice: no arguments, no network, no optional packages.
The one thing it must never do is announce a side the coin did not land on -
so the flip comes from the operating system's randomness source, a missing
source is reported as a failure rather than papered over with a fixed answer,
and a result that is neither "heads" nor "tails" is refused rather than read
aloud.
"""

from __future__ import annotations

import random
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: The two faces of the coin. A fair coin; nothing here is configurable.
HEADS = "heads"
TAILS = "tails"
SIDES: tuple[str, str] = (HEADS, TAILS)

# OS-backed randomness (``os.urandom``), so two flips can never share a seed
# and no test or caller can accidentally make the coin predictable.
_SYSTEM_RANDOM = random.SystemRandom()


def _flip() -> str:
    """One flip from the operating system's entropy source.

    A seam: tests replace this to pin a side or to simulate a machine with no
    randomness available.
    """
    return _SYSTEM_RANDOM.choice(SIDES)


@tool(
    name="coin_flip",
    description=(
        "Flip a fair coin and return either 'heads' or 'tails'. Call this "
        "whenever the user asks to flip or toss a coin, says 'heads or tails', "
        "or needs a fair fifty-fifty decision between two options (who goes "
        "first, which of two choices to take). Every call is a fresh, genuinely "
        "random flip; do not invent the outcome yourself."
    ),
    # No parameters. The declaration therefore omits the field entirely rather
    # than sending an empty object schema, which the realtime API rejects.
    parameters=None,
    timeout_seconds=5.0,
)
def coin_flip(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Flip once and say the side, or say honestly why no flip happened."""
    try:
        side = _flip()
    except (NotImplementedError, OSError) as exc:
        # ``os.urandom`` raises when the platform offers no randomness source.
        # Falling back to a fixed or time-seeded answer would be a fake flip.
        return ToolResult.failure(
            f"I could not flip the coin: this system offers no source of randomness ({exc})."
        )
    if side not in SIDES:
        return ToolResult.failure(
            f"The flip produced {side!r}, which is neither heads nor tails, "
            "so I am not reporting it."
        )
    return ToolResult.ok(f"The coin landed on {side}.")
