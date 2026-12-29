"""The conversation loop, end to end, against a scripted backend.

Every behaviour Step 1 claims is asserted here with no network, no API key and
no audio hardware - which is the point of putting the speech service behind a
port in the first place.
"""

from __future__ import annotations

import asyncio

from muharraqi.adapters.audio.offline import CapturingSink, SilentSource
from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.adapters.realtime.scripted import ScriptedClient
from muharraqi.core.audio import MICROPHONE_FORMAT, SPEAKER_FORMAT
from muharraqi.core.conversation import (
    AssistantTranscript,
    AudioDelta,
    ConversationState,
    Interrupted,
    SessionResumptionUpdate,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.errors import FatalSessionError
from muharraqi.core.ports import SessionConfig
from muharraqi.core.tools import ToolCall
from muharraqi.kernel.backoff import BackoffPolicy
from muharraqi.kernel.engine import ConversationEngine
from muharraqi.tools.registry import ToolRegistry, tool


class FakeClock:
    """Time that never actually passes, so reconnect tests run instantly."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds
        await asyncio.sleep(0)  # yield so other tasks progress


def _registry_with_probe() -> tuple[ToolRegistry, list[dict]]:
    registry = ToolRegistry()
    seen: list[dict] = []

    @tool(name="probe", description="Records that it ran.", registry=registry)
    def probe(arguments, context):  # type: ignore[no-untyped-def]
        seen.append(dict(arguments))
        return "probe ran"

    return registry, seen


def _engine(
    client: ScriptedClient,
    registry: ToolRegistry,
    presenter: RecordingPresenter,
    *,
    sink: CapturingSink | None = None,
    clock: FakeClock | None = None,
    suppress_microphone_while_speaking: bool = False,
) -> ConversationEngine:
    return ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=200),
        audio_sink=sink or CapturingSink(),
        presenter=presenter,
        registry=registry,
        session_config=SessionConfig(model="test-model", system_instruction="Be brief."),
        backoff_policy=BackoffPolicy(initial_seconds=1.0, max_seconds=4.0, jitter_ratio=0.0),
        clock=clock or FakeClock(),
        healthy_session_seconds=30.0,
        suppress_microphone_while_speaking=suppress_microphone_while_speaking,
    )


def test_speech_reaches_the_speaker_and_transcripts_reach_the_display() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    sink = CapturingSink()
    tone = b"\x01\x02" * 4800  # 9600 bytes = exactly 4 playback slices

    client = ScriptedClient(
        [
            [
                UserTranscript(text="Hello there", is_final=True),
                AssistantTranscript(text="Good evening.", is_final=True),
                AudioDelta(pcm=tone),
                TurnComplete(),
            ]
        ]
    )
    engine = _engine(client, registry, presenter, sink=sink)
    asyncio.run(engine.run(max_sessions=1))

    assert presenter.user_lines == ["Hello there"]
    assert presenter.assistant_lines == ["Good evening."]
    assert b"".join(sink.written) == tone
    # Audio arrived as slices, not one blob, so an interrupt could cut in.
    assert len(sink.written) == 4
    assert all(len(chunk) <= SPEAKER_FORMAT.bytes_for_duration(50) for chunk in sink.written)


def test_a_streamed_turn_coalesces_into_one_message() -> None:
    """The reported bug: the service streams a turn word by word, and each
    word became its own line. Now the words accumulate into ONE growing
    display message and ONE committed line per turn."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient(
        [
            [
                # One assistant turn arriving as five separate chunks, exactly
                # as the live native-audio service delivers it.
                AssistantTranscript(text="يا هلا", is_final=False),
                AssistantTranscript(text="ومرحبا", is_final=False),
                AssistantTranscript(text="سيدي،", is_final=False),
                AssistantTranscript(text="شلونك", is_final=False),
                AssistantTranscript(text="اليوم؟", is_final=False),
                TurnComplete(),
            ]
        ]
    )
    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    # One finished line for the whole turn, not five.
    assert presenter.assistant_lines == ["يا هلا ومرحبا سيدي، شلونك اليوم؟"]
    # The live display grew: each chunk pushed the accumulated text so far,
    # and the last partial already held the complete sentence.
    assert [speaker for speaker, _ in presenter.partials] == ["assistant"] * 5
    assert presenter.partials[0][1] == "يا هلا"
    assert presenter.partials[-1][1] == "يا هلا ومرحبا سيدي، شلونك اليوم؟"


def test_a_speaker_switch_commits_the_previous_turn() -> None:
    """No explicit end-of-user-turn arrives; the assistant starting to speak
    is what finishes the user's line."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient(
        [
            [
                UserTranscript(text="تقدر", is_final=False),
                UserTranscript(text="تسوي", is_final=False),
                AssistantTranscript(text="أكيد", is_final=False),
                AssistantTranscript(text="أقدر", is_final=False),
                TurnComplete(),
            ]
        ]
    )
    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    assert presenter.user_lines == ["تقدر تسوي"]
    assert presenter.assistant_lines == ["أكيد أقدر"]


def test_microphone_audio_is_streamed_up() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.02)

    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    assert client.sessions[0].audio_sent, "no microphone audio reached the session"


def test_a_tool_call_is_executed_and_answered() -> None:
    registry, seen = _registry_with_probe()
    presenter = RecordingPresenter()

    client = ScriptedClient(
        [
            [
                ToolCallsRequested(
                    calls=(ToolCall(id="call-1", name="probe", arguments={"x": 1}),)
                ),
                TurnComplete(),
            ]
        ],
        gap_seconds=0.02,
        # A real service waits for the tool response it just asked for; it does
        # not hang up milliseconds later. Without the wait this asserts a race,
        # not a behaviour.
        linger_seconds=0.5,
    )
    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    assert seen == [{"x": 1}]
    replies = client.sessions[0].tool_results
    assert len(replies) == 1
    assert replies[0].call.id == "call-1"
    assert replies[0].result.text == "probe ran"
    assert not replies[0].result.failed


def test_an_interruption_discards_queued_speech() -> None:
    """Queued audio is stale the instant the user cuts in."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()

    class SlowSink(CapturingSink):
        async def write(self, pcm: bytes) -> None:
            await asyncio.sleep(0.05)  # keeps the queue backed up
            await super().write(pcm)

    sink = SlowSink()
    one_second = b"\x00" * SPEAKER_FORMAT.bytes_per_second  # 20 slices

    client = ScriptedClient(
        [
            [
                AudioDelta(pcm=one_second),
                Interrupted(),
                TurnComplete(),
            ]
        ],
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter, sink=sink)
    asyncio.run(engine.run(max_sessions=1))

    # Far less than the full second survived the interrupt.
    assert sink.total_bytes < len(one_second) / 2


def test_a_dropped_session_reconnects_and_backs_off() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    clock = FakeClock()

    client = ScriptedClient(
        [
            [AssistantTranscript(text="first", is_final=True)],
            [AssistantTranscript(text="second", is_final=True)],
            [AssistantTranscript(text="third", is_final=True)],
        ],
        end_each_with=ConnectionError("socket closed"),
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=3))

    assert client.connect_attempts == 3
    assert presenter.assistant_lines == ["first", "second", "third"]
    # Delays grew between attempts instead of hammering the endpoint.
    assert clock.slept == [1.0, 2.0]
    assert ConversationState.RECONNECTING in presenter.states


def test_a_failing_connection_is_retried_until_it_succeeds() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    clock = FakeClock()

    client = ScriptedClient(
        [[AssistantTranscript(text="finally connected", is_final=True)]],
        connect_failures=2,
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=3))

    assert client.connect_attempts == 3
    assert presenter.assistant_lines == ["finally connected"]


def test_the_resumption_handle_is_replayed_on_the_next_connection() -> None:
    """Without this, every reconnect meets a stranger who forgot the last turn."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()

    client = ScriptedClient(
        [
            [
                SessionResumptionUpdate(handle="handle-abc", resumable=True),
                AssistantTranscript(text="before the drop", is_final=True),
            ],
            [AssistantTranscript(text="after the drop", is_final=True)],
        ],
        end_each_with=ConnectionError("socket closed"),
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=2))

    assert client.configs_seen[0].resumption_handle is None
    assert client.configs_seen[1].resumption_handle == "handle-abc"
    assert engine.resumption_handle == "handle-abc"


def test_an_unresumable_handle_is_not_stored() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient(
        [[SessionResumptionUpdate(handle="ignore-me", resumable=False)]],
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    assert engine.resumption_handle is None


def test_a_rejected_credential_stops_instead_of_looping() -> None:
    """Retrying a bad key forever hides the one thing the user must fix."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    clock = FakeClock()

    client = ScriptedClient(
        [[]],
        connect_failures=99,
        failure=FatalSessionError("The API key was rejected."),
    )
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=10))

    assert client.connect_attempts == 1  # stopped after the first attempt
    assert any("rejected" in problem for problem in presenter.problems)
    assert clock.slept == []  # never even waited to retry


def test_a_fatal_error_raised_mid_stream_is_still_recognised() -> None:
    """Failures inside a task arrive wrapped in an ExceptionGroup.

    If the supervisor does not unwrap them, a rejected credential is
    indistinguishable from a dropped socket and gets retried forever.
    """
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    clock = FakeClock()

    client = ScriptedClient(
        [[AssistantTranscript(text="about to fail", is_final=True)]],
        end_each_with=FatalSessionError("The API key was rejected."),
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=5))

    assert client.connect_attempts == 1  # did not retry a hopeless credential
    assert any("rejected" in problem for problem in presenter.problems)
    assert clock.slept == []


def test_a_transient_error_raised_mid_stream_is_retried() -> None:
    """The mirror image: a dropped socket must not be treated as fatal."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    clock = FakeClock()

    client = ScriptedClient(
        [
            [AssistantTranscript(text="one", is_final=True)],
            [AssistantTranscript(text="two", is_final=True)],
        ],
        end_each_with=ConnectionError("socket closed"),
        gap_seconds=0.01,
    )
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=2))

    assert client.connect_attempts == 2
    assert presenter.problems == []  # a routine drop is not shouted at the user


def test_a_long_healthy_session_resets_the_backoff() -> None:
    """A connection that lasted must not inherit the previous long delay."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()

    class AgingClock(FakeClock):
        """Every session appears to last a full minute."""

        def monotonic(self) -> float:
            self.now += 30.0
            return self.now

    client = ScriptedClient(
        [[TurnComplete()], [TurnComplete()], [TurnComplete()]],
        end_each_with=ConnectionError("socket closed"),
        gap_seconds=0.01,
    )
    clock = AgingClock()
    engine = _engine(client, registry, presenter, clock=clock)
    asyncio.run(engine.run(max_sessions=3))

    # Reset each time, so every wait is the initial delay rather than 1, 2, 4.
    assert clock.slept == [1.0, 1.0]


def test_every_session_sees_the_current_tool_roster() -> None:
    registry, _ = _registry_with_probe()
    presenter = RecordingPresenter()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01)

    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    names = [spec.name for spec in client.configs_seen[0].tools]
    assert names == ["probe"]


def test_typed_text_reaches_the_live_session() -> None:
    """The dashboard's text box goes through this path."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    delivered: list[bool] = []

    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.4)
    engine = _engine(client, registry, presenter)

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run(max_sessions=1))
        await asyncio.sleep(0.1)  # let the session come up
        delivered.append(await engine.send_text("hello from the browser"))
        await runner

    asyncio.run(scenario())

    assert delivered == [True]
    assert client.sessions[0].text_sent == ["hello from the browser"]


def test_typed_text_is_refused_when_there_is_no_session() -> None:
    """Saying 'not delivered' beats silently swallowing the user's message."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient([[TurnComplete()]])
    engine = _engine(client, registry, presenter)

    assert asyncio.run(engine.send_text("nobody is listening")) is False


def test_interrupt_discards_queued_speech_on_demand() -> None:
    """What the dashboard's stop button calls."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()

    class SlowSink(CapturingSink):
        async def write(self, pcm: bytes) -> None:
            await asyncio.sleep(0.05)
            await super().write(pcm)

    sink = SlowSink()
    one_second = b"\x00" * SPEAKER_FORMAT.bytes_per_second
    client = ScriptedClient(
        [[AudioDelta(pcm=one_second), TurnComplete()]],
        gap_seconds=0.01,
        linger_seconds=0.4,
    )
    engine = _engine(client, registry, presenter, sink=sink)

    async def scenario() -> int:
        runner = asyncio.create_task(engine.run(max_sessions=1))
        await asyncio.sleep(0.15)
        dropped = engine.interrupt()
        await runner
        return dropped

    dropped = asyncio.run(scenario())

    assert dropped > 0  # queued speech was actually thrown away
    assert sink.total_bytes < len(one_second)


def test_the_engine_reports_a_final_stopped_state() -> None:
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01)

    engine = _engine(client, registry, presenter)
    asyncio.run(engine.run(max_sessions=1))

    assert presenter.states[-1] is ConversationState.STOPPED
    assert engine.state is ConversationState.STOPPED


def test_a_recorded_voice_clip_is_streamed_up_and_the_turn_is_closed() -> None:
    """The press-to-talk path: record in the browser, send on the second tap."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    delivered: list[bool] = []

    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.4)
    engine = _engine(client, registry, presenter)

    # One second of 16 kHz mono s16le, which is what the dashboard posts.
    clip = b"\x01\x02" * MICROPHONE_FORMAT.sample_rate

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run(max_sessions=1))
        await asyncio.sleep(0.1)  # let the session come up
        delivered.append(await engine.send_voice_clip(clip))
        await runner

    asyncio.run(scenario())

    session = client.sessions[0]
    assert delivered == [True]

    # The live microphone is pumping digital silence up the same session, so
    # the clip's chunks are interleaved with it. Drop the silence to isolate
    # what press-to-talk actually sent.
    spoken = [chunk for chunk in session.audio_sent if chunk.strip(b"\x00")]

    # Sent in microphone-sized pieces, not one oversized write...
    assert len(spoken) > 1
    # ...losing nothing on the way.
    assert b"".join(spoken) == clip
    # A clip has no trailing silence, so the turn must be closed explicitly or
    # the model waits for speech that never arrives.
    assert session.audio_turns_ended == 1


def test_a_voice_clip_is_refused_when_there_is_no_session() -> None:
    """The browser must be told its recording did not reach the model."""
    registry = ToolRegistry()
    client = ScriptedClient([[TurnComplete()]])
    engine = _engine(client, registry, RecordingPresenter())

    assert asyncio.run(engine.send_voice_clip(b"\x01\x02" * 1000)) is False


def test_an_empty_voice_clip_is_never_sent() -> None:
    """A mis-tap must not open a turn with nothing in it."""
    registry = ToolRegistry()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.3)
    engine = _engine(client, registry, RecordingPresenter())

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run(max_sessions=1))
        await asyncio.sleep(0.1)
        assert await engine.send_voice_clip(b"") is False
        await runner

    asyncio.run(scenario())
    assert client.sessions[0].audio_turns_ended == 0


def test_the_microphone_is_gated_while_the_assistant_speaks() -> None:
    """The fix for replies that died after one word.

    Without this the assistant hears itself through the speakers, the service
    reads that as the user barging in, and it cuts its own sentence short.
    """
    registry = ToolRegistry()
    tone = b"\x20\x11" * 4000

    client = ScriptedClient(
        [[AudioDelta(pcm=tone), TurnComplete()]],
        gap_seconds=0.01,
        linger_seconds=0.5,
    )
    engine = _engine(
        client,
        registry,
        RecordingPresenter(),
        suppress_microphone_while_speaking=True,
    )
    asyncio.run(engine.run(max_sessions=1))

    session = client.sessions[0]
    # The microphone was producing all along; none of it may have gone up
    # while speech was queued or playing.
    assert session.audio_sent == [], (
        "microphone audio escaped while the assistant was speaking"
    )


def test_an_ungated_engine_still_streams_the_microphone() -> None:
    """Headphone users keep true barge-in; the gate is a choice, not a law."""
    registry = ToolRegistry()
    tone = b"\x20\x11" * 4000

    client = ScriptedClient(
        [[AudioDelta(pcm=tone), TurnComplete()]],
        gap_seconds=0.01,
        linger_seconds=0.5,
    )
    engine = _engine(client, registry, RecordingPresenter())
    asyncio.run(engine.run(max_sessions=1))

    assert client.sessions[0].audio_sent, "the gate must be switchable off"


def test_muting_stops_the_microphone_and_reports_the_new_state() -> None:
    """What the dashboard's mute button calls."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.4)
    engine = _engine(client, registry, presenter)
    engine._suppress_while_speaking = False  # isolate mute from the speech gate

    assert engine.muted is False
    assert engine.toggle_mute() is True

    asyncio.run(engine.run(max_sessions=1))

    assert client.sessions[0].audio_sent == [], "a muted microphone must send nothing"
    assert engine.toggle_mute() is False
    assert any("muted" in note.lower() for note in presenter.notices)


def test_the_instruction_is_rebuilt_fresh_on_every_connection() -> None:
    """The prompt must carry live context, not a boot-time snapshot."""
    registry = ToolRegistry()
    builds: list[int] = []

    def factory() -> str:
        builds.append(len(builds))
        return f"instruction build {len(builds)}"

    client = ScriptedClient(
        [[TurnComplete()], [TurnComplete()]],
        end_each_with=ConnectionError("drop"),
        gap_seconds=0.01,
    )
    engine = ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=200),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=registry,
        session_config=SessionConfig(model="test-model", system_instruction="base"),
        backoff_policy=BackoffPolicy(initial_seconds=1.0, max_seconds=4.0, jitter_ratio=0.0),
        clock=FakeClock(),
        instruction_factory=factory,
    )
    asyncio.run(engine.run(max_sessions=2))

    seen = [config.system_instruction for config in client.configs_seen]
    assert seen == ["instruction build 1", "instruction build 2"]


def test_a_broken_instruction_factory_never_blocks_connecting() -> None:
    """The personality failing is bad; the assistant not starting is worse."""
    registry = ToolRegistry()

    def broken() -> str:
        raise RuntimeError("prompt store corrupted")

    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01)
    engine = ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=50),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=registry,
        session_config=SessionConfig(model="test-model", system_instruction="the fallback"),
        backoff_policy=BackoffPolicy(initial_seconds=1.0, max_seconds=4.0, jitter_ratio=0.0),
        clock=FakeClock(),
        instruction_factory=broken,
    )
    asyncio.run(engine.run(max_sessions=1))

    assert client.configs_seen[0].system_instruction == "the fallback"


def test_a_system_message_from_a_timer_thread_is_spoken() -> None:
    """The path a firing reminder takes: thread -> engine -> live session."""
    import threading

    registry = ToolRegistry()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.5)
    engine = _engine(client, registry, RecordingPresenter())

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run(max_sessions=1))
        await asyncio.sleep(0.1)  # session up, loop captured
        thread = threading.Thread(
            target=engine.post_system_message, args=("[SYSTEM_ALERT] tea is ready",)
        )
        thread.start()
        thread.join()
        await runner

    asyncio.run(scenario())

    assert client.sessions[0].text_sent == ["[SYSTEM_ALERT] tea is ready"]


def test_a_system_message_with_no_loop_reaches_the_presenter() -> None:
    """An alert must never vanish because nothing is running to speak it."""
    registry = ToolRegistry()
    presenter = RecordingPresenter()
    engine = _engine(ScriptedClient([[TurnComplete()]]), registry, presenter)

    engine.post_system_message("[SYSTEM_ALERT] orphaned alert")

    assert "[SYSTEM_ALERT] orphaned alert" in presenter.notices


def test_a_quiet_user_gets_exactly_one_proactive_check_in() -> None:
    """After enough silence, one [PROACTIVE_CHECK] goes up - and only one,
    because it re-arms only on real user activity."""
    registry = ToolRegistry()
    clock = FakeClock()

    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.6)
    engine = ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=400),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=registry,
        session_config=SessionConfig(model="test-model", system_instruction="Be brief."),
        backoff_policy=BackoffPolicy(initial_seconds=1.0, max_seconds=4.0, jitter_ratio=0.0),
        clock=clock,
        proactive_idle_seconds=10.0,
    )
    asyncio.run(engine.run(max_sessions=1))

    proactive = [
        text for text in client.sessions[0].text_sent if "[PROACTIVE_CHECK]" in text
    ]
    assert len(proactive) == 1, f"expected exactly one check-in, got {len(proactive)}"
    assert "silent" in proactive[0]


def test_proactive_stays_silent_when_disabled() -> None:
    registry = ToolRegistry()
    clock = FakeClock()
    client = ScriptedClient([[TurnComplete()]], gap_seconds=0.01, linger_seconds=0.4)
    engine = ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=200),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=registry,
        session_config=SessionConfig(model="test-model", system_instruction="Be brief."),
        backoff_policy=BackoffPolicy(initial_seconds=1.0, max_seconds=4.0, jitter_ratio=0.0),
        clock=clock,
        proactive_idle_seconds=0.0,
    )
    asyncio.run(engine.run(max_sessions=1))

    assert not any("[PROACTIVE_CHECK]" in text for text in client.sessions[0].text_sent)


# ── push-to-talk ─────────────────────────────────────────────────────────────


def _ptt_engine(
    client: ScriptedClient, presenter: RecordingPresenter, *, idle_close: float = 0.4
) -> ConversationEngine:
    """Real clock on purpose: push-to-talk is about wall-time quiet."""
    return ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256, max_chunks=400),
        audio_sink=CapturingSink(),
        presenter=presenter,
        registry=ToolRegistry(),
        session_config=SessionConfig(model="test-model", system_instruction="Be brief."),
        backoff_policy=BackoffPolicy(initial_seconds=0.05, max_seconds=0.1, jitter_ratio=0.0),
        push_to_talk=True,
        idle_close_seconds=idle_close,
    )


async def _until(condition, timeout: float = 4.0) -> None:  # type: ignore[no-untyped-def]
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition never became true")
        await asyncio.sleep(0.02)


def test_push_to_talk_connects_on_press_sends_on_release_and_idles_out(
    monkeypatch,  # type: ignore[no-untyped-def]
) -> None:
    """The owner's rule: nothing open until the key is held; the turn closes
    when it is released; the session closes after quiet - even when the model
    never answers (the reply grace, shortened here, must not pin it open)."""
    from muharraqi.kernel import engine as engine_module

    monkeypatch.setattr(engine_module, "_REPLY_GRACE_S", 0.3)
    presenter = RecordingPresenter()
    client = ScriptedClient([[], []], linger_seconds=3.0)
    engine = _ptt_engine(client, presenter)

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run())
        await asyncio.sleep(0.15)
        assert client.connect_attempts == 0, "no key, no connection"
        assert engine.state is ConversationState.IDLE

        engine.press_to_talk()
        await _until(lambda: engine._session is not None)
        session = client.sessions[0]
        await _until(lambda: len(session.audio_sent) > 0)  # microphone open, streaming

        engine.release_to_talk()
        await _until(lambda: session.audio_turns_ended == 1)  # the turn was closed

        await _until(lambda: engine._session is None and engine.state is ConversationState.IDLE)
        assert client.connect_attempts == 1, "idle close must not reconnect"

        engine.request_stop()
        await asyncio.wait_for(runner, timeout=3.0)

    asyncio.run(scenario())
    assert any("closing the session" in n for n in presenter.notices)


def test_speech_during_the_connect_handshake_is_buffered_not_lost() -> None:
    from contextlib import asynccontextmanager

    class SlowConnect(ScriptedClient):
        @asynccontextmanager
        async def connect(self, config):  # type: ignore[no-untyped-def,override]
            await asyncio.sleep(0.3)  # the real service takes a moment
            async with super().connect(config) as session:
                yield session

    client = SlowConnect([[]], linger_seconds=3.0)
    engine = _ptt_engine(client, RecordingPresenter())

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run())
        await asyncio.sleep(0.05)
        engine.press_to_talk()
        await asyncio.sleep(0.15)      # talking while still connecting
        engine.release_to_talk()       # ...and done before it connected
        await _until(lambda: client.sessions and client.sessions[0].audio_turns_ended == 1)
        session = client.sessions[0]
        assert len(session.audio_sent) > 0, "buffered speech must reach the session"
        engine.request_stop()
        await asyncio.wait_for(runner, timeout=3.0)

    asyncio.run(scenario())


def test_a_reminder_wakes_a_session_in_push_to_talk_mode() -> None:
    client = ScriptedClient([[]], linger_seconds=3.0)
    engine = _ptt_engine(client, RecordingPresenter())

    async def scenario() -> None:
        runner = asyncio.create_task(engine.run())
        await asyncio.sleep(0.1)
        assert client.connect_attempts == 0
        engine.post_system_message("[SYSTEM_ALERT] Reminder: call Ali")
        await _until(lambda: client.sessions and client.sessions[0].text_sent)
        assert "call Ali" in client.sessions[0].text_sent[0]
        engine.request_stop()
        await asyncio.wait_for(runner, timeout=3.0)

    asyncio.run(scenario())
