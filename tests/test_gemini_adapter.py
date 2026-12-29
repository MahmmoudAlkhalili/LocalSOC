"""The Gemini translation layer, exercised against a fake SDK session.

No network and no SDK install: ``_GeminiSession`` is handed a stand-in with the
same surface, which is enough to pin the behaviours that cost real conversations
when they regress.
"""

from __future__ import annotations

import asyncio
from typing import Any

from muharraqi.adapters.realtime.gemini_live import _GeminiSession
from muharraqi.core.audio import MICROPHONE_FORMAT


class FakeSdkSession:
    """Records what the adapter asked the SDK to do."""

    def __init__(self) -> None:
        self.audio_sent: list[bytes] = []
        self.realtime_kwargs: list[dict[str, Any]] = []

    async def send_realtime_input(self, **kwargs: Any) -> None:
        self.realtime_kwargs.append(kwargs)
        audio = kwargs.get("audio")
        if audio is not None:
            self.audio_sent.append(audio.data)


class FakeTypes:
    """The two SDK constructors this path touches."""

    class Blob:
        def __init__(self, data: bytes, mime_type: str) -> None:
            self.data = data
            self.mime_type = mime_type

    class FunctionResponse:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)


def test_tool_failure_is_explicit_on_the_live_voice_wire():
    from muharraqi.core.tools import ToolCall, ToolInvocation, ToolResult

    sent = []

    class Sdk:
        async def send_tool_response(self, **kwargs):
            sent.extend(kwargs["function_responses"])

    session = _GeminiSession(Sdk(), FakeTypes)
    asyncio.run(session.send_tool_results([
        ToolInvocation(ToolCall("1", "android_control"), ToolResult.failure("No tap was sent.")),
    ]))
    assert sent[0].response["failed"] is True
    assert sent[0].response["result"] == "No tap was sent."


def test_tool_call_precedes_same_packet_turn_complete():
    from types import SimpleNamespace

    from muharraqi.core.conversation import ToolCallsRequested, TurnComplete

    message = _Message(text="premature success", turn_complete=True)
    message.tool_call = SimpleNamespace(function_calls=[
        SimpleNamespace(id="1", name="android_task", args={"action": "start"}),
    ])
    events = _GeminiSession(FakeSdkSession(), FakeTypes)._translate(message)
    kinds = [type(event) for event in events]
    assert kinds.index(ToolCallsRequested) < kinds.index(TurnComplete)


class _Message:
    """The minimal shape of one SDK server message."""

    def __init__(self, text: str | None = None, turn_complete: bool = False) -> None:
        self.data = None
        self.tool_call = None
        self.session_resumption_update = None
        self.server_content = type(
            "ServerContent",
            (),
            {
                "output_transcription": (
                    type("T", (), {"text": text})() if text else None
                ),
                "input_transcription": None,
                "interrupted": False,
                "turn_complete": turn_complete,
            },
        )()


class TurnScopedSdkSession:
    """Mimics the real SDK: each ``receive()`` call yields ONE turn, then stops.

    That per-turn contract - receive() breaks at turn_complete by design - is
    exactly what the adapter once mistook for a closed connection.
    """

    def __init__(self, turns: list[list[_Message]]) -> None:
        self._turns = turns
        self.receive_calls = 0

    async def receive(self):  # type: ignore[no-untyped-def]
        self.receive_calls += 1
        if self._turns:
            for message in self._turns.pop(0):
                yield message
        # A drained session yields nothing: the stream is over.


def test_one_session_spans_many_model_turns() -> None:
    """The regression that killed every reply at its first turn boundary.

    The SDK ends ``receive()`` after each turn. The adapter must call it
    again, not report the session closed - closing tears down playback and
    discards whatever the assistant was still saying.
    """
    sdk = TurnScopedSdkSession(
        [
            [_Message(text="first reply", turn_complete=True)],
            [_Message(text="second reply", turn_complete=True)],
        ]
    )
    session = _GeminiSession(sdk, FakeTypes)

    async def collect() -> list[str]:
        texts: list[str] = []
        async for event in session.events():
            text = getattr(event, "text", None)
            if text:
                texts.append(text)
        return texts

    texts = asyncio.run(collect())

    # Both turns arrived through ONE events() stream...
    assert texts == ["first reply", "second reply"]
    # ...which means receive() was re-entered instead of ending the session,
    # and the drained stream still ended cleanly rather than spinning.
    assert sdk.receive_calls == 3


def test_ending_a_clip_appends_silence_rather_than_ending_the_stream() -> None:
    """The regression that ate replies.

    ``audio_stream_end=True`` ends the client's whole audio stream, so the
    service answered and then closed the session - and whenever teardown beat
    the model's first words, the user got no reply at all. Silence ends the
    turn the way a spoken sentence does and leaves the session open.
    """
    sdk = FakeSdkSession()
    session = _GeminiSession(sdk, FakeTypes)

    asyncio.run(session.end_audio_turn())

    assert sdk.audio_sent, "ending a clip must put something on the wire"
    silence = b"".join(sdk.audio_sent)
    assert silence.strip(b"\x00") == b"", "the padding must actually be silent"
    # Comfortably longer than the pause that counts as end-of-speech.
    assert MICROPHONE_FORMAT.duration_ms(len(silence)) >= 1000

    # The flag that closed sessions must not come back.
    assert not any("audio_stream_end" in kwargs for kwargs in sdk.realtime_kwargs)


def test_microphone_audio_is_tagged_with_the_wire_format() -> None:
    """A wrong rate here is heard as chipmunk speech, not as an error."""
    sdk = FakeSdkSession()
    session = _GeminiSession(sdk, FakeTypes)

    asyncio.run(session.send_audio(b"\x01\x02" * 100))

    assert sdk.audio_sent == [b"\x01\x02" * 100]
    assert sdk.realtime_kwargs[0]["audio"].mime_type == "audio/pcm;rate=16000"
