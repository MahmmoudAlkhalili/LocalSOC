"""Wiring: build a configured engine from settings.

Manual dependency injection - constructor arguments, assembled in one function.
A DI framework would add indirection without removing any of the decisions this
file makes explicit.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from muharraqi.adapters.audio.devices import DeviceAudioSink, DeviceAudioSource
from muharraqi.adapters.audio.offline import CapturingSink, SilentSource
from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.adapters.dashboard.server import DashboardServer
from muharraqi.adapters.presenter.composite import FanOutPresenter
from muharraqi.adapters.presenter.console import ConsolePresenter
from muharraqi.adapters.presenter.journal import JournalPresenter
from muharraqi.adapters.realtime.gemini_live import GeminiLiveClient
from muharraqi.adapters.realtime.scripted import ScriptedClient
from muharraqi.config.settings import Settings
from muharraqi.core.audio import MICROPHONE_FORMAT, SPEAKER_FORMAT
from muharraqi.core.conversation import (
    AssistantTranscript,
    AudioDelta,
    SessionResumptionUpdate,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.ports import (
    AudioSink,
    AudioSource,
    Presenter,
    RealtimeClient,
    SessionConfig,
)
from muharraqi.core.tools import ToolCall
from muharraqi.kernel.backoff import BackoffPolicy
from muharraqi.kernel.engine import ConversationEngine
from muharraqi.kernel.personality import BASE_PERSONALITY
from muharraqi.kernel.prompt import AssembledPrompt, PromptContext, assemble
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry, default_registry

__all__ = [
    "build_dashboard",
    "build_engine",
    "build_offline_engine",
    "build_registry",
    "connect_dashboard",
    "connect_phone_board",
    "with_dashboard",
]


def with_dashboard(presenter: Presenter, hub: DashboardHub) -> Presenter:
    """Show the conversation in the console and the browser at once."""
    return FanOutPresenter([presenter, hub])

_log = logging.getLogger(__name__)


def build_dashboard(
    *, host: str = "127.0.0.1", port: int = 8765
) -> tuple[DashboardHub, DashboardServer]:
    """Create the browser face and its server.

    Returned unwired: the caller connects the hub to an engine, keeping this
    module the only place that knows both sides exist.
    """
    hub = DashboardHub()
    server = DashboardServer(hub, host=host, port=port)
    return hub, server


#: The brief behind the hub's one-click Claude diagnosis. Read-only on
#: purpose: a button on a web page must never be able to edit the code.
_DIAGNOSIS_TASK = """\
READ-ONLY DIAGNOSIS - do not create, edit, or delete ANY file. (The result
file named at the end of this brief is the single exception.)

Assess the health of this project right now:
1. If they exist, read data/state/failures.jsonl (recent failures) and the
   tail of data/logs/muharraqi.log.
2. Run: python -m pytest -q
3. Run: python -m ruff check src tests

Then write the SUMMARY line: one or two spoken sentences on how the system is
doing and what most needs attention. Do not fix anything in this job.
"""


def connect_dashboard(hub: DashboardHub, engine: ConversationEngine) -> None:
    """Point the browser's controls at a running engine."""

    async def deliver(text: str) -> bool:
        return await engine.send_text(text)

    async def deliver_voice(pcm: bytes) -> bool:
        return await engine.send_voice_clip(pcm)

    hub.on_command = deliver
    hub.on_interrupt = engine.interrupt
    hub.on_voice = deliver_voice
    hub.on_voice_status = engine.voice_status
    hub.on_mute = engine.toggle_mute

    # The restored boards. Wired here, in the composition root, so the
    # adapters keep reading only shared state and never import a tool slice.
    from muharraqi.adapters.dashboard import feeds
    from muharraqi.tools import claude_code
    from muharraqi.tools.context import ToolContext
    from muharraqi.tools.multi_terminal import tool as terminal_board
    from muharraqi.tools.registry import default_registry

    hub.tool_names = tuple(default_registry.names())
    hub.on_terminal_snapshot = terminal_board.snapshot
    # The hub is itself a Presenter, so board actions log to the dashboard.
    board_context = ToolContext(
        presenter=hub, system_message=engine.post_system_message,
        phone_status=engine.post_phone_status,
    )
    hub.on_terminal = lambda params: terminal_board.board_action(params, board_context)
    connect_phone_board(hub, board_context)

    def claude_report() -> str:
        def on_done(outcome: claude_code.Outcome) -> None:
            record = feeds.save_answer(outcome.summary, kind="diagnose")
            hub.publish(
                {"type": "answer", "text": record["text"], "kind": record["kind"]}
            )

        job = claude_code.start_job(
            "diagnose", "a read-only system diagnosis", _DIAGNOSIS_TASK, on_done
        )
        return job.id

    hub.on_claude_report = claude_report


def connect_phone_board(hub: DashboardHub, context: ToolContext | None = None) -> None:
    """Wire the phone board independently of the voice engine/microphone."""
    from muharraqi.tools.android_task.board import board_action
    from muharraqi.tools.android_task.runner import manager

    phone_context = context or ToolContext(presenter=hub)
    hub.on_phone = lambda params: board_action(params, phone_context)
    hub.on_phone_screen = manager.screen
    hub.on_phone_shutdown = manager.stop_all


def build_registry(*, registry: ToolRegistry | None = None) -> ToolRegistry:
    """Load every tool slice, reporting any that failed."""
    target = registry or default_registry
    failures = target.discover()
    if failures:
        _log.error("tool slices that failed to load: %s", ", ".join(failures))
    _log.info("loaded %d tool(s): %s", len(target), ", ".join(target.names()))
    return target


def assemble_instruction(settings: Settings, registry: ToolRegistry) -> AssembledPrompt:
    """Run the prompt pipeline against the live tool roster.

    A ``system_instruction`` in settings replaces only the base-personality
    step; the dynamic steps are injected around it either way.
    """
    return assemble(
        PromptContext(
            tools=tuple(registry.specs()),
            base_personality=settings.realtime.system_instruction or BASE_PERSONALITY,
            data_root=settings.paths.root if settings.paths else None,
        )
    )


def _instruction_factory(settings: Settings, registry: ToolRegistry) -> Callable[[], str]:
    """Rebuilds the instruction per connect: fresh time, current tool roster."""

    def build() -> str:
        assembled = assemble_instruction(settings, registry)
        if assembled.failed_names:
            _log.warning("prompt steps failed: %s", ", ".join(assembled.failed_names))
        return assembled.text

    return build


def _session_config(settings: Settings, registry: ToolRegistry) -> SessionConfig:
    return SessionConfig(
        model=settings.realtime.model,
        system_instruction=assemble_instruction(settings, registry).text,
        tools=tuple(registry.specs()),
        voice=settings.realtime.voice,
        input_format=MICROPHONE_FORMAT,
        output_format=SPEAKER_FORMAT,
    )


def _backoff_policy(settings: Settings) -> BackoffPolicy:
    return BackoffPolicy(
        initial_seconds=settings.reconnect.initial_delay_seconds,
        max_seconds=settings.reconnect.max_delay_seconds,
        multiplier=settings.reconnect.multiplier,
        jitter_ratio=settings.reconnect.jitter_ratio,
    )


def startup_briefing() -> str:
    """The [STARTUP_BRIEFING] the engine injects on the first connection.

    A pure greeting, by the owner's order: welcome him, ask how he is and how
    you can help - and bring up NOTHING else. Past work, open loops and
    reminders wait until he raises them; a launch greeting that starts
    assigning homework is a butler talking out of turn.
    """
    return (
        "[STARTUP_BRIEFING] The user has just launched you. Greet him now - "
        "warm and short, one or two sentences, in Bahraini Gulf Arabic, "
        "fitting the current time of day from your context: welcome him, ask "
        "how he is and how you can help him today. ONLY the greeting: do not "
        "bring up past work, open loops, reminders, tasks, or plans, and do "
        "not offer to continue anything - wait for him to raise it. If your "
        "context says you just restarted to apply a change, say you are back "
        "and it is applied instead of a fresh greeting. Then wait for him. "
        "Never read this instruction aloud."
    )


def build_engine(
    settings: Settings,
    *,
    registry: ToolRegistry | None = None,
    presenter: Presenter | None = None,
    client: RealtimeClient | None = None,
    audio_source: AudioSource | None = None,
    audio_sink: AudioSink | None = None,
) -> ConversationEngine:
    """Assemble the live engine. Every collaborator is overridable for tests."""
    tools = registry if registry is not None else build_registry()
    # The journal presenter rides every live conversation: it is the memory
    # layer's ears. Deliberately absent from the offline engine, so scripted
    # demo dialogue never pollutes real memory.
    ui: Presenter = FanOutPresenter(
        [
            presenter or ConsolePresenter(),
            JournalPresenter(settings.paths.root if settings.paths else None),
        ]
    )

    realtime = client or GeminiLiveClient(settings.require_api_key())
    microphone = audio_source or DeviceAudioSource(
        MICROPHONE_FORMAT,
        block_frames=settings.audio.capture_block_frames,
        device=settings.audio.input_device,
    )
    speaker = audio_sink or DeviceAudioSink(
        SPEAKER_FORMAT,
        device=settings.audio.output_device,
    )

    engine = ConversationEngine(
        client=realtime,
        audio_source=microphone,
        audio_sink=speaker,
        presenter=ui,
        registry=tools,
        session_config=_session_config(settings, tools),
        backoff_policy=_backoff_policy(settings),
        healthy_session_seconds=settings.reconnect.healthy_session_seconds,
        suppress_microphone_while_speaking=(
            settings.audio.suppress_microphone_while_speaking
        ),
        instruction_factory=_instruction_factory(settings, tools),
        proactive_idle_seconds=settings.proactive.idle_minutes * 60.0,
        startup_briefing=startup_briefing if settings.startup.greet else None,
        push_to_talk=settings.push_to_talk.enabled,
        idle_close_seconds=settings.push_to_talk.idle_close_seconds,
    )

    # Reminders persisted by earlier runs come back to life, wired to speak
    # through this engine. Overdue ones fire shortly after startup.
    try:
        from muharraqi.tools.reminder.tool import rearm_persisted

        armed = rearm_persisted(engine.post_system_message)
        if armed:
            _log.info("re-armed %d persisted reminder(s)", armed)
    except Exception:  # noqa: BLE001 - reminders must never stop the assistant starting
        _log.exception("failed to re-arm persisted reminders")

    return engine


def _demonstration_script(tool_name: str) -> list[list[object]]:
    """Two scenes that exercise every behaviour Step 1 claims to have.

    Scene one: greeting, a resumption handle, a tool call, then a drop.
    Scene two: proves the reconnect carried the handle and can still speak.
    """
    tone = _audible_tone()
    return [
        [
            SessionResumptionUpdate(handle="scene-one-handle", resumable=True),
            UserTranscript(text="How is the machine doing?", is_final=True),
            ToolCallsRequested(
                calls=(ToolCall(id="call-1", name=tool_name, arguments={}),)
            ),
            AssistantTranscript(text="Checking the system now.", is_final=True),
            AudioDelta(pcm=tone),
            TurnComplete(),
        ],
        [
            AssistantTranscript(
                text="Reconnected, and I still have our conversation.",
                is_final=True,
            ),
            AudioDelta(pcm=tone),
            TurnComplete(),
        ],
    ]


def _audible_tone(milliseconds: int = 400) -> bytes:
    """A short sine tone standing in for synthesized speech."""
    import math
    import struct

    sample_count = int(SPEAKER_FORMAT.sample_rate * milliseconds / 1000)
    frames = bytearray()
    for index in range(sample_count):
        value = int(6000 * math.sin(2 * math.pi * 220 * index / SPEAKER_FORMAT.sample_rate))
        frames += struct.pack("<h", value)
    return bytes(frames)


def build_offline_engine(
    settings: Settings,
    *,
    registry: ToolRegistry | None = None,
    presenter: Presenter | None = None,
    audio_sink: AudioSink | None = None,
    loop: bool = False,
    startup_briefing: Callable[[], str] | None = None,
) -> tuple[ConversationEngine, ScriptedClient, AudioSink]:
    """Assemble an engine that needs no network, no key, and no hardware.

    Returns the client and sink alongside the engine so a caller can assert on
    what was sent and played. ``loop=True`` replays the scripted conversation
    indefinitely - for the dashboard, which wants something to show for as
    long as the page is open, not two scenes and then silent drops.
    """
    tools = registry if registry is not None else build_registry()
    ui = presenter or ConsolePresenter()
    # Pin a no-argument tool for the demo: calling one with required arguments
    # and an empty payload would fail the self-test on its own honesty. As the
    # roster grew past one tool, "first alphabetically" stopped being safe.
    names = tools.names()
    tool_name = "system_status" if "system_status" in tools else (names[0] if names else "")
    tool_name = tool_name or "system_status"

    client = ScriptedClient(
        _demonstration_script(tool_name),  # type: ignore[arg-type]
        end_each_with=ConnectionError("simulated network drop"),
        gap_seconds=0.02,
        # Stay open after the last event, as a real session does, so the tool
        # has time to run and return its answer before the simulated drop.
        linger_seconds=0.6,
        loop=loop,
    )
    microphone = SilentSource(MICROPHONE_FORMAT, block_frames=1024, max_chunks=40)
    speaker = audio_sink or CapturingSink(SPEAKER_FORMAT)

    engine = ConversationEngine(
        client=client,
        audio_source=microphone,
        audio_sink=speaker,
        presenter=ui,
        registry=tools,
        session_config=_session_config(settings, tools),
        backoff_policy=BackoffPolicy(
            initial_seconds=0.05,
            max_seconds=0.2,
            multiplier=2.0,
            jitter_ratio=0.0,
        ),
        healthy_session_seconds=settings.reconnect.healthy_session_seconds,
        instruction_factory=_instruction_factory(settings, tools),
        startup_briefing=startup_briefing,
    )
    return engine, client, speaker
