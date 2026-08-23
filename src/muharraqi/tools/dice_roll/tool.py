"""Roll a six-sided die.

A deliberately small slice: no arguments, no network, no optional packages.
The one thing it must never do is speak a number the die could not show - so
the roll comes from the operating system's randomness source, a missing source
is reported as a failure rather than papered over with a fixed value, and a
result outside 1..6 is refused rather than read aloud.
"""

from __future__ import annotations

import random
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: Faces of the die. A standard six-sided die; nothing here is configurable.
LOWEST_FACE = 1
HIGHEST_FACE = 6

# OS-backed randomness (``os.urandom``), so two rolls can never share a seed
# and no test or caller can accidentally make the die predictable.
_SYSTEM_RANDOM = random.SystemRandom()


def _roll() -> int:
    """One roll from the operating system's entropy source.

    A seam: tests replace this to pin a face or to simulate a machine with no
    randomness available.
    """
    return _SYSTEM_RANDOM.randint(LOWEST_FACE, HIGHEST_FACE)


@tool(
    name="dice_roll",
    description=(
        "Roll a standard six-sided die and return one random whole number from 1 "
        "to 6. Call this whenever the user asks to roll a die or dice, throw a "
        "die, wants a random number between one and six, or needs a fair chance "
        "pick (who goes first, which of up to six options to take). Every call "
        "is a fresh, genuinely random roll; do not invent the number yourself."
    ),
    # No parameters. The declaration therefore omits the field entirely rather
    # than sending an empty object schema, which the realtime API rejects.
    parameters=None,
    timeout_seconds=5.0,
)
def dice_roll(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Roll once and say the face, or say honestly why no roll happened."""
    try:
        face = _roll()
    except (NotImplementedError, OSError) as exc:
        # ``os.urandom`` raises when the platform offers no randomness source.
        # Falling back to a fixed or time-seeded number would be a fake roll.
        return ToolResult.failure(
            f"I could not roll the die: this system offers no source of randomness ({exc})."
        )
    if not LOWEST_FACE <= face <= HIGHEST_FACE:
        return ToolResult.failure(
            f"The roll produced {face}, which is not a face of a six-sided die, "
            "so I am not reporting it."
        )
    return ToolResult.ok(f"You rolled a {face}.")
