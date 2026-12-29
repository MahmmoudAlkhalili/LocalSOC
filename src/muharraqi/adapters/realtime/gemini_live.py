"""Gemini Live realtime speech adapter.

This module is the *only* place in the codebase that knows this vendor's SDK
exists. It translates in both directions - our :class:`SessionConfig` into their
connect options, their message stream into our provider-neutral events - so
swapping providers later means writing a sibling module, not touching the kernel.

Three details are load-bearing and easy to lose in a rewrite:

* **Context-window compression.** Without a sliding window the session is
  terminated mid-sentence once the window fills, and a large system prompt
  fills it quickly.
* **Session resumption.** These sockets drop routinely; replaying the newest
  handle is what makes a reconnect continue the conversation rather than meet a
  stranger.
* **Empty parameter schemas.** A no-argument tool must omit ``parameters``
  entirely or the socket is closed with a protocol error. That rule is enforced
  once, in :meth:`ToolSpec.declaration`, and simply used here.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Any

from muharraqi.core.audio import MICROPHONE_FORMAT
from muharraqi.core.conversation import (
    AssistantTranscript,
    AudioDelta,
    Interrupted,
    SessionEvent,
    SessionResumptionUpdate,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.errors import (
    ConfigurationError,
    FatalSessionError,
    StaleResumptionError,
    TransientSessionError,
)
from muharraqi.core.ports import SessionConfig
from muharraqi.core.tools import ToolCall, ToolInvocation

__all__ = ["GeminiLiveClient", "gemini_backend_available"]

_log = logging.getLogger(__name__)

_INSTALL_HINT = (
    "The Gemini client library is not installed. Install it with:\n"
    "    pip install -e .[live]\n"
    "or run with --offline to use the scripted, hardware-free mode."
)

# Substrings that identify a credential or request problem no retry can fix.
_FATAL_MARKERS = (
    "api key not valid",
    "api_key_invalid",
    "permission_denied",
    "unauthenticated",
    "invalid authentication",
)
# The protocol error raised for a malformed request, most often a stale
# resumption handle. Recoverable, but only by reconnecting cold.
_INVALID_ARGUMENT_MARKERS = ("1007", "invalid argument")

#: How much silence to append after a recorded clip. Comfortably longer than
#: the pause automatic activity detection treats as end-of-speech, so a clip
#: reliably ends the turn without the caller waiting on a marginal gap.
_TRAILING_SILENCE_MS = 1200


def _import_sdk() -> tuple[Any, Any]:
    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ConfigurationError(_INSTALL_HINT) from exc
    return genai, types


def gemini_backend_available() -> bool:
    try:
        _import_sdk()
    except ConfigurationError:
        return False
    return True


def classify_error(exc: BaseException) -> Exception:
    """Map a provider exception onto our transient/fatal taxonomy."""
    text = str(exc).lower()
    if any(marker in text for marker in _FATAL_MARKERS):
        return FatalSessionError(
            "The API key was rejected. Check the key configured for Muharraqi "
            f"and try again. (provider said: {exc})"
        )
    if any(marker in text for marker in _INVALID_ARGUMENT_MARKERS):
        return StaleResumptionError(str(exc))
    return TransientSessionError(f"{type(exc).__name__}: {exc}")


class _GeminiSession:
    """Wraps one live SDK session behind our :class:`RealtimeSession` port."""

    def __init__(self, session: Any, types_module: Any) -> None:
        self._session = session
        self._types = types_module

    async def send_audio(self, pcm: bytes) -> None:
        blob = self._types.Blob(data=pcm, mime_type=MICROPHONE_FORMAT.mime_type())
        try:
            await self._session.send_realtime_input(audio=blob)
        except TypeError:
            # Older SDK builds expose the same thing as ``media=``. Tolerated
            # so a minor version bump does not take the microphone offline.
            await self._session.send_realtime_input(
                media={"data": pcm, "mime_type": MICROPHONE_FORMAT.mime_type()}
            )

    async def end_audio_turn(self) -> None:
        """Mark the end of a recorded clip by appending silence.

        Deliberately *not* ``send_realtime_input(audio_stream_end=True)``. That
        flag ends the client's whole audio stream, not one turn: the service
        answers and then closes the session, which cost us replies outright
        whenever the teardown won the race against the model's first words.

        Silence is what automatic activity detection is already listening for,
        so a clip padded with it ends exactly like a spoken sentence does - and
        the session stays open for the answer, and for the next clip.
        """
        silence = b"\x00" * MICROPHONE_FORMAT.bytes_for_duration(_TRAILING_SILENCE_MS)
        await self.send_audio(silence)

    async def send_text(self, text: str, *, end_of_turn: bool = True) -> None:
        await self._session.send_client_content(
            turns={"parts": [{"text": text}]},
            turn_complete=end_of_turn,
        )

    async def send_tool_results(self, invocations: Sequence[ToolInvocation]) -> None:
        if not invocations:
            return
        responses = [
            self._types.FunctionResponse(
                id=invocation.call.id,
                name=invocation.call.name,
                response={
                    "result": invocation.result.text,
                    "silent": invocation.result.silent,
                    "failed": invocation.result.failed,
                },
            )
            for invocation in invocations
        ]
        await self._session.send_tool_response(function_responses=responses)

    async def events(self) -> AsyncIterator[SessionEvent]:
        """Translate the SDK's message stream into provider-neutral events.

        One call to the SDK's ``receive()`` yields exactly one model turn - it
        stops at ``turn_complete`` by design, not because the connection ended.
        Treating that boundary as a closed session was the bug that tore the
        whole stack down after every reply, discarding still-queued speech
        mid-sentence, so ``receive()`` is called again for as long as the
        socket lives. A genuinely dead connection raises out of ``receive()``;
        a drained stream that yields nothing at all is a clean close.
        """
        try:
            while True:
                saw_message = False
                async for message in self._session.receive():
                    saw_message = True
                    for event in self._translate(message):
                        yield event
                if not saw_message:
                    return
        except Exception as exc:
            raise classify_error(exc) from exc

    def _translate(self, message: Any) -> list[SessionEvent]:
        events: list[SessionEvent] = []

        data = getattr(message, "data", None)
        if data:
            events.append(AudioDelta(pcm=data))

        server_content = getattr(message, "server_content", None)
        if server_content is not None:
            # These transcriptions stream a turn in fragments (a word or few
            # at a time), NOT one final string - so each is a delta. The
            # engine coalesces the run into one message and treats the turn
            # boundary (``turn_complete`` below) as the finish; marking them
            # final here is what made every word land as its own line.
            output = getattr(server_content, "output_transcription", None)
            if output is not None and getattr(output, "text", None):
                events.append(AssistantTranscript(text=output.text, is_final=False))

            user_input = getattr(server_content, "input_transcription", None)
            if user_input is not None and getattr(user_input, "text", None):
                events.append(UserTranscript(text=user_input.text, is_final=False))

            if getattr(server_content, "interrupted", False):
                events.append(Interrupted())

        tool_call = getattr(message, "tool_call", None)
        if tool_call is not None:
            calls = tuple(
                ToolCall(
                    id=getattr(function_call, "id", "") or "",
                    name=getattr(function_call, "name", "") or "",
                    arguments=dict(getattr(function_call, "args", None) or {}),
                )
                for function_call in (getattr(tool_call, "function_calls", None) or ())
            )
            if calls:
                events.append(ToolCallsRequested(calls=calls))

        resumption = getattr(message, "session_resumption_update", None)
        if resumption is not None:
            events.append(
                SessionResumptionUpdate(
                    handle=getattr(resumption, "new_handle", None),
                    resumable=bool(getattr(resumption, "resumable", False)),
                )
            )

        # Tool calls in the same packet must arm the speech guard BEFORE a
        # turn boundary can release audio generated ahead of their result.
        if server_content is not None and getattr(server_content, "turn_complete", False):
            events.append(TurnComplete())

        return events


class GeminiLiveClient:
    """Opens Gemini Live sessions. Satisfies :class:`RealtimeClient`."""

    def __init__(self, api_key: str, *, api_version: str = "v1beta") -> None:
        if not api_key:
            raise ConfigurationError("A Gemini API key is required.")
        self._api_key = api_key
        self._api_version = api_version

    def _build_connect_config(self, config: SessionConfig, types_module: Any) -> Any:
        declarations = [spec.declaration() for spec in config.tools]

        options: dict[str, Any] = {
            "response_modalities": ["AUDIO"],
            "system_instruction": config.system_instruction,
            # Transcripts of both sides: the conversation must be displayable
            # and, in later steps, journalled.
            "input_audio_transcription": {},
            "output_audio_transcription": {},
        }
        if declarations:
            options["tools"] = [{"function_declarations": declarations}]
        if config.voice:
            options["speech_config"] = types_module.SpeechConfig(
                voice_config=types_module.VoiceConfig(
                    prebuilt_voice_config=types_module.PrebuiltVoiceConfig(
                        voice_name=config.voice
                    )
                )
            )
        # Always request a handle, replaying the previous one when we have it.
        options["session_resumption"] = types_module.SessionResumptionConfig(
            handle=config.resumption_handle or None
        )
        if config.compress_context_window:
            options["context_window_compression"] = (
                types_module.ContextWindowCompressionConfig(
                    sliding_window=types_module.SlidingWindow()
                )
            )
        return types_module.LiveConnectConfig(**options)

    @asynccontextmanager
    async def connect(self, config: SessionConfig) -> AsyncIterator[_GeminiSession]:
        genai, types_module = _import_sdk()
        # A fresh client per connection avoids inheriting stale HTTP state from
        # a socket that just failed.
        client = genai.Client(
            api_key=self._api_key,
            http_options={"api_version": self._api_version},
        )
        connect_config = self._build_connect_config(config, types_module)

        _log.info(
            "connecting to %s (tools=%d, resuming=%s)",
            config.model,
            len(config.tools),
            bool(config.resumption_handle),
        )
        try:
            async with client.aio.live.connect(
                model=config.model, config=connect_config
            ) as raw_session:
                yield _GeminiSession(raw_session, types_module)
        except Exception as exc:
            raise classify_error(exc) from exc
