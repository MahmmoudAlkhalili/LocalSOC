"""The bridge between the engine and every connected browser.

Split out from the HTTP server on purpose: this half is plain asyncio with no
web framework in sight, so the fan-out, replay and back-pressure rules are
testable without starting a server or opening a socket.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from muharraqi.core.conversation import ConversationState

__all__ = ["DashboardHub", "WebSocketLike"]

_log = logging.getLogger(__name__)

#: How much recent conversation a newly-connected browser is replayed. Enough
#: to rebuild the visible transcript after a refresh, bounded so a long session
#: cannot grow the buffer without limit.
_HISTORY_LIMIT = 200


class WebSocketLike(Protocol):
    """The slice of a WebSocket this hub actually uses."""

    async def send_json(self, data: Any) -> None: ...


class DashboardHub:
    """Fans conversation events out to browsers, and commands back to the engine."""

    def __init__(self) -> None:
        self._clients: set[WebSocketLike] = set()
        self._history: deque[dict[str, Any]] = deque(maxlen=_HISTORY_LIMIT)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._state = ConversationState.STARTING
        #: Set by the composition root; the hub never imports the engine.
        self.on_command: Callable[[str], Awaitable[bool]] | None = None
        self.on_interrupt: Callable[[], int] | None = None
        self.on_voice: Callable[[bytes], Awaitable[bool]] | None = None
        self.on_voice_status: Callable[[], dict[str, object]] | None = None
        #: Returns the resulting muted state.
        self.on_mute: Callable[[], bool] | None = None
        #: The terminals board: run one action, and snapshot the live jobs.
        #: Both blocking-safe (the server runs them in a worker thread).
        self.on_terminal: Callable[[dict[str, Any]], str] | None = None
        self.on_terminal_snapshot: Callable[[], dict[str, Any]] | None = None
        self.on_phone: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        self.on_phone_screen: Callable[[str], bytes | None] | None = None
        self.on_phone_shutdown: Callable[[], None] | None = None
        #: Starts a read-only Claude diagnosis; returns the job id.
        self.on_claude_report: Callable[[], str] | None = None
        #: The live tool roster, for the knowledge graph. Plain names only,
        #: so the hub still never imports the registry.
        self.tool_names: tuple[str, ...] = ()

    # ------------------------------------------------------------ engine side

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Record the loop that owns the sockets, so any thread can publish."""
        self._loop = loop

    def publish(self, message: dict[str, Any]) -> None:
        """Queue a message for every browser. Safe to call from any thread."""
        if message.get("type") == "log":
            self._history.append(message)
        loop = self._loop
        if loop is None or not self._clients:
            return
        if loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(lambda: asyncio.ensure_future(self._broadcast(message)))
        except RuntimeError:
            # The loop shut down between the check and the call. Nothing to do.
            _log.debug("dropped a dashboard message during shutdown")

    async def _broadcast(self, message: dict[str, Any]) -> None:
        # Send concurrently: one slow browser must not delay the others.
        if not self._clients:
            return
        await asyncio.gather(
            *(self._send_one(client, message) for client in tuple(self._clients)),
            return_exceptions=True,
        )

    async def _send_one(self, client: WebSocketLike, message: dict[str, Any]) -> None:
        try:
            await client.send_json(message)
        except Exception:  # noqa: BLE001 - a dead socket is normal, not exceptional
            self._clients.discard(client)

    # ----------------------------------------------------------- browser side

    async def attach(self, client: WebSocketLike) -> None:
        """Register a browser and bring it up to date."""
        self._clients.add(client)
        # Current state first, so the page paints correctly before any history.
        with contextlib.suppress(Exception):
            await client.send_json({"type": "state", "value": self._state.value})
            for entry in tuple(self._history):
                await client.send_json(entry)

    def detach(self, client: WebSocketLike) -> None:
        self._clients.discard(client)

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def submit_command(self, text: str) -> bool:
        """Hand a typed command to the engine. False if it was not delivered."""
        handler = self.on_command
        if handler is None or not text.strip():
            return False
        delivered = await handler(text)
        if delivered:
            # Echo immediately so the user sees their own words without waiting
            # for the service to transcribe them back.
            self.publish({"type": "log", "speaker": "user", "text": text})
        return delivered

    async def submit_voice(self, pcm: bytes, *, seconds: float) -> bool:
        """Hand a recorded clip to the engine. False if it was not delivered."""
        handler = self.on_voice
        if handler is None or not pcm:
            return False
        delivered = await handler(pcm)
        if delivered:
            # The service will transcribe it in a moment, but the user deserves
            # immediate proof their recording left the browser.
            self.publish(
                {
                    "type": "log",
                    "speaker": "system",
                    "text": f"Sent a {seconds:.1f}s voice message.",
                }
            )
        return delivered

    # --------------------------------------------------- Presenter port impl

    def state_changed(self, state: ConversationState) -> None:
        self._state = state
        self.publish({"type": "state", "value": state.value})

    def user_said(self, text: str) -> None:
        self.publish({"type": "log", "speaker": "user", "text": text})

    def assistant_said(self, text: str) -> None:
        self.publish({"type": "log", "speaker": "jarvis", "text": text})

    def transcript_delta(self, speaker: str, text: str) -> None:
        # The live, growing turn. The page fills ONE bubble from these, then
        # replaces it with the matching "log" when the turn finishes - so a
        # spoken turn is a single message that fills in, not a line per word.
        who = "jarvis" if speaker == "assistant" else "user"
        self.publish({"type": "transcript", "speaker": who, "text": text})

    def tool_started(self, name: str) -> None:
        self.publish({"type": "log", "speaker": "system", "text": f"Running {name}..."})

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None:
        status = "failed" if failed else "ok"
        self.publish(
            {"type": "log", "speaker": "system", "text": f"{name} [{status}] {summary}"}
        )

    def notice(self, message: str) -> None:
        self.publish({"type": "log", "speaker": "system", "text": message})

    def problem(self, message: str) -> None:
        self.publish({"type": "log", "speaker": "system", "text": f"Problem: {message}"})
