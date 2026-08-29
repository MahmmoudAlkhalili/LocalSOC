"""A realtime backend driven by a script instead of a network.

This is not a mock bolted on for one test. It is a first-class adapter that
makes the hardest behaviours in the system observable without a network, an API
key, or a working microphone:

* a session that **drops** so the reconnect path actually runs,
* a **resumption handle** that must survive into the next connection,
* a **tool call** that must be executed and answered,
* an **interruption** that must silence queued speech.

Anything the engine can do against a real service, it can be made to do here -
deterministically, in milliseconds.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from muharraqi.core.conversation import SessionEvent
from muharraqi.core.ports import SessionConfig
from muharraqi.core.tools import ToolInvocation

__all__ = ["Scene", "ScriptedClient", "ScriptedSession"]

#: A scene is one connection's worth of events. A factory is accepted so a
#: scene can react to what the engine did in the previous one.
Scene = Sequence[SessionEvent] | Callable[[SessionConfig], Sequence[SessionEvent]]


@dataclass
class ScriptedSession:
    """Replays a fixed list of events, recording what the engine sent back."""

    events_to_emit: Sequence[SessionEvent]
    config: SessionConfig
    #: Raised after the last event, to simulate a mid-conversation drop.
    end_with: BaseException | None = None
    #: Pause between events; keeps ordering observable without real delays.
    gap_seconds: float = 0.0
    #: How long the session stays open after its final event. A real session
    #: does not vanish the instant it stops speaking - it waits, which is what
    #: gives an in-flight tool time to return its result.
    linger_seconds: float = 0.0

    audio_sent: list[bytes] = field(default_factory=list)
    text_sent: list[str] = field(default_factory=list)
    tool_results: list[ToolInvocation] = field(default_factory=list)
    #: How many times a clip was marked complete, so a test can prove the turn
    #: was actually closed rather than left waiting for more speech.
    audio_turns_ended: int = 0

    async def send_audio(self, pcm: bytes) -> None:
        self.audio_sent.append(pcm)

    async def end_audio_turn(self) -> None:
        self.audio_turns_ended += 1

    async def send_text(self, text: str, *, end_of_turn: bool = True) -> None:
        self.text_sent.append(text)

    async def send_tool_results(self, invocations: Sequence[ToolInvocation]) -> None:
        self.tool_results.extend(invocations)

    async def events(self) -> AsyncIterator[SessionEvent]:
        for event in self.events_to_emit:
            if self.gap_seconds:
                await asyncio.sleep(self.gap_seconds)
            yield event
        if self.linger_seconds:
            await asyncio.sleep(self.linger_seconds)
        if self.end_with is not None:
            raise self.end_with
        # Falling off the end is a clean close, which the engine treats as a
        # finished session rather than a failure.


class ScriptedClient:
    """Hands out one :class:`ScriptedSession` per scene, in order.

    ``connect_failures`` makes the first N connection attempts raise, which is
    how the backoff-and-retry path gets exercised without waiting on a real
    outage.
    """

    def __init__(
        self,
        scenes: Iterable[Scene],
        *,
        end_each_with: BaseException | None = None,
        connect_failures: int = 0,
        failure: BaseException | None = None,
        gap_seconds: float = 0.0,
        linger_seconds: float = 0.0,
        loop: bool = False,
    ) -> None:
        self._scenes = list(scenes)
        #: Replay the scenes from the top once exhausted, instead of serving
        #: silent sessions that only ever drop. What `--offline --dashboard`
        #: needs: a conversation to look at for as long as the page is open.
        self._loop = loop
        self._end_each_with = end_each_with
        self._connect_failures = connect_failures
        self._failure = failure or ConnectionError("scripted connection failure")
        self._gap_seconds = gap_seconds
        self._linger_seconds = linger_seconds

        self.connect_attempts = 0
        self.configs_seen: list[SessionConfig] = []
        self.sessions: list[ScriptedSession] = []

    @asynccontextmanager
    async def connect(self, config: SessionConfig) -> AsyncIterator[ScriptedSession]:
        self.connect_attempts += 1
        self.configs_seen.append(config)

        if self.connect_attempts <= self._connect_failures:
            raise self._failure

        index = len(self.sessions)
        if self._loop and self._scenes:
            index %= len(self._scenes)
        if index >= len(self._scenes):
            # Scenes exhausted: stay open but silent, so the engine's own stop
            # condition decides when to finish rather than a scripted accident.
            scene: Sequence[SessionEvent] = ()
        else:
            raw = self._scenes[index]
            scene = raw(config) if callable(raw) else raw

        session = ScriptedSession(
            events_to_emit=scene,
            config=config,
            end_with=self._end_each_with,
            gap_seconds=self._gap_seconds,
            linger_seconds=self._linger_seconds,
        )
        self.sessions.append(session)
        try:
            yield session
        finally:
            pass
