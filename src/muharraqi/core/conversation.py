"""Conversation state and the events a realtime session emits.

The event types are a provider-neutral vocabulary. Every speech backend has its
own message shape; adapters translate into these so the kernel never learns a
vendor's schema, and so a scripted backend can drive the engine in tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from muharraqi.core.tools import ToolCall

__all__ = [
    "AssistantTranscript",
    "AudioDelta",
    "ConversationState",
    "Interrupted",
    "SessionEvent",
    "SessionResumptionUpdate",
    "ToolCallsRequested",
    "TurnComplete",
    "UserTranscript",
]


class ConversationState(StrEnum):
    """What the assistant is doing, as a user would describe it.

    Deliberately a small closed set: every surface (console now, browser and
    desktop window later) renders the same states, so they can never drift.
    """

    STARTING = "starting"
    CONNECTING = "connecting"
    LISTENING = "listening"
    THINKING = "thinking"
    SPEAKING = "speaking"
    RECONNECTING = "reconnecting"
    #: Push-to-talk: no session open, microphone closed, waiting for the key.
    IDLE = "idle"
    STOPPED = "stopped"


@dataclass(frozen=True, slots=True)
class AudioDelta:
    """A chunk of synthesized speech to play."""

    pcm: bytes


@dataclass(frozen=True, slots=True)
class UserTranscript:
    """What the service heard from the user."""

    text: str
    is_final: bool = False


@dataclass(frozen=True, slots=True)
class AssistantTranscript:
    """The text of what the assistant is currently saying."""

    text: str
    is_final: bool = False


@dataclass(frozen=True, slots=True)
class ToolCallsRequested:
    """The model wants one or more tools run before it continues."""

    calls: tuple[ToolCall, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class TurnComplete:
    """The model finished its turn; nothing further is coming for it."""


@dataclass(frozen=True, slots=True)
class Interrupted:
    """The service detected the user speaking over the assistant."""


@dataclass(frozen=True, slots=True)
class SessionResumptionUpdate:
    """A handle that lets the next connection continue this conversation.

    These connections drop routinely. Without replaying a handle, every
    reconnect starts a stranger who has forgotten the last five minutes.
    """

    handle: str | None
    resumable: bool = True


SessionEvent = (
    AudioDelta
    | UserTranscript
    | AssistantTranscript
    | ToolCallsRequested
    | TurnComplete
    | Interrupted
    | SessionResumptionUpdate
)
