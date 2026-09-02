"""Ports: the boundaries the kernel is allowed to talk through.

These are :class:`typing.Protocol` classes, so an adapter satisfies one by
having the right shape - no base class to inherit, no registration step. The
kernel imports only this module; adapters implement it. That is the whole of
the dependency rule, and ``tests/test_architecture.py`` enforces it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from muharraqi.core.audio import AudioFormat
from muharraqi.core.conversation import ConversationState, SessionEvent
from muharraqi.core.tools import ToolInvocation, ToolSpec

__all__ = [
    "AudioSink",
    "AudioSource",
    "Clock",
    "Presenter",
    "RealtimeClient",
    "RealtimeSession",
    "SessionConfig",
]


@dataclass(frozen=True, slots=True)
class SessionConfig:
    """Everything needed to open one realtime session.

    Assembled fresh per connection because a reconnect must carry the newest
    resumption handle and the current tool roster, not the ones that were true
    when the process started.
    """

    model: str
    system_instruction: str
    tools: Sequence[ToolSpec] = field(default_factory=tuple)
    voice: str | None = None
    input_format: AudioFormat | None = None
    output_format: AudioFormat | None = None
    resumption_handle: str | None = None
    # Without a sliding context window the session is terminated mid-sentence
    # once the window fills, and a large system prompt fills it quickly.
    compress_context_window: bool = True


@runtime_checkable
class RealtimeSession(Protocol):
    """One live, bidirectional conversation with a speech model."""

    async def send_audio(self, pcm: bytes) -> None:
        """Stream one chunk of microphone audio upward."""

    async def send_text(self, text: str, *, end_of_turn: bool = True) -> None:
        """Inject text as if the user (or the system) had said it."""

    async def send_tool_results(self, invocations: Sequence[ToolInvocation]) -> None:
        """Return tool outcomes so the model can continue its turn."""

    async def end_audio_turn(self) -> None:
        """Signal that the audio just sent was a complete utterance.

        Streaming a microphone continuously needs no such marker - the service's
        own activity detection finds the gaps. A *clip* has no trailing silence
        to detect, so without this the model waits for speech that never comes.
        """

    def events(self) -> AsyncIterator[SessionEvent]:
        """Yield events until the session ends, then stop cleanly."""


@runtime_checkable
class RealtimeClient(Protocol):
    """Opens realtime sessions. One implementation per speech provider."""

    def connect(self, config: SessionConfig) -> AbstractAsyncContextManager[RealtimeSession]:
        """Open a session, guaranteeing teardown when the block exits."""


@runtime_checkable
class AudioSource(Protocol):
    """A microphone, or anything shaped like one."""

    @property
    def format(self) -> AudioFormat: ...

    def stream(self) -> AbstractAsyncContextManager[AsyncIterator[bytes]]:
        """Open the device and yield PCM chunks until the block exits."""


@runtime_checkable
class AudioSink(Protocol):
    """A speaker, or anything shaped like one."""

    @property
    def format(self) -> AudioFormat: ...

    def open(self) -> AbstractAsyncContextManager[None]:
        """Acquire the output device for the duration of the block."""

    async def write(self, pcm: bytes) -> None:
        """Play one chunk. Must not return before the chunk is consumed."""


@runtime_checkable
class Presenter(Protocol):
    """Where the conversation is shown. Console now; web and desktop later.

    Every method is fire-and-forget from the kernel's perspective: a failing
    display must never propagate into the audio path.
    """

    def state_changed(self, state: ConversationState) -> None: ...

    def user_said(self, text: str) -> None: ...

    def assistant_said(self, text: str) -> None: ...

    def transcript_delta(self, speaker: str, text: str) -> None:
        """A turn still in progress: ``text`` is everything said so far.

        The realtime service streams a turn word by word; this fires on each
        word with the growing text, so a live UI can show ONE message that
        fills in rather than a new line per word. ``speaker`` is ``"user"``
        or ``"assistant"``. The complete turn still arrives once, at the end,
        via :meth:`user_said` / :meth:`assistant_said` - a presenter that
        only wants finished lines may ignore this entirely.
        """

    def tool_started(self, name: str) -> None: ...

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None: ...

    def notice(self, message: str) -> None:
        """An operational message: connecting, reconnecting, degraded mode."""

    def problem(self, message: str) -> None:
        """Something went wrong that the user deserves to know about."""


@runtime_checkable
class Clock(Protocol):
    """Time, injectable so backoff and timeouts are testable without waiting."""

    def monotonic(self) -> float: ...

    async def sleep(self, seconds: float) -> None: ...
