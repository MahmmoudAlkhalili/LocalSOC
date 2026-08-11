"""The conversation engine: the heartbeat of the assistant.

Two nested loops.

The **supervisor** (:meth:`ConversationEngine.run`) owns session lifetime. These
connections drop routinely - minutes, not hours - so a drop is normal operation,
not an error path: it reconnects with exponential backoff and replays the newest
resumption handle so the conversation continues instead of restarting cold. It
stops only when told to, or on a failure reconnecting cannot fix.

The **session** (:meth:`_run_session`) owns one connection, running three
concurrent pumps that share it:

    microphone -> send_audio        (uplink)
    events     -> transcripts, playback, tool calls   (downlink)
    playback   -> speaker           (output)

Cancelling any one tears down all three together, which is what makes a dropped
socket a clean restart rather than a leak.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
from collections.abc import AsyncIterator, Callable, Sequence

from muharraqi.core.audio import MICROPHONE_FORMAT, SPEAKER_FORMAT, iter_frames
from muharraqi.core.conversation import (
    AssistantTranscript,
    AudioDelta,
    ConversationState,
    Interrupted,
    SessionEvent,
    SessionResumptionUpdate,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.errors import FatalSessionError, StaleResumptionError
from muharraqi.core.ports import (
    AudioSink,
    AudioSource,
    Clock,
    Presenter,
    RealtimeClient,
    RealtimeSession,
    SessionConfig,
)
from muharraqi.core.tools import ToolCall
from muharraqi.kernel.backoff import Backoff, BackoffPolicy
from muharraqi.kernel.dispatcher import ToolDispatcher
from muharraqi.kernel.playback import PlaybackBuffer
from muharraqi.tools.registry import ToolRegistry

__all__ = ["ConversationEngine", "SystemClock"]

_log = logging.getLogger(__name__)

# How long the player waits with an empty queue before concluding the assistant
# has stopped speaking. Long enough to bridge network jitter between chunks,
# short enough that the state flips back promptly.
_SPEECH_END_TIMEOUT_S = 0.25

# How much of a recorded clip goes up per write. Matches the live microphone's
# granularity, so a long recording travels the same path as a live one.
_UPLINK_CHUNK_MS = 64

# How long the microphone stays shut after the last sample is played. Speakers
# lag the write, and a room keeps ringing briefly, so releasing the gate the
# instant playback ends still lets the tail of the assistant's own sentence
# back in - which is exactly the bite the gate exists to prevent.
_ECHO_TAIL_S = 0.6


class SystemClock:
    """The real clock. Swapped for a fake in tests so nothing ever sleeps."""

    def monotonic(self) -> float:
        return asyncio.get_running_loop().time()

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class _SessionClosed(Exception):
    """Internal signal: the event stream ended, so tear the pumps down."""


def _flatten(exc: BaseException) -> list[BaseException]:
    """Every leaf exception inside a (possibly nested) exception group."""
    if isinstance(exc, BaseExceptionGroup):
        return [leaf for inner in exc.exceptions for leaf in _flatten(inner)]
    return [exc]


def _root_cause(exc: BaseException) -> BaseException:
    """Unwrap an ExceptionGroup down to the failure worth reporting.

    A task group reports ``ExceptionGroup: unhandled errors in a TaskGroup``,
    which tells an operator nothing. What they need is the ``ConnectionError``
    inside it.
    """
    leaves = _flatten(exc)
    return leaves[0] if leaves else exc


class ConversationEngine:
    """Runs the voice conversation for as long as it is asked to."""

    def __init__(
        self,
        *,
        client: RealtimeClient,
        audio_source: AudioSource,
        audio_sink: AudioSink,
        presenter: Presenter,
        registry: ToolRegistry,
        session_config: SessionConfig,
        backoff_policy: BackoffPolicy | None = None,
        clock: Clock | None = None,
        healthy_session_seconds: float = 30.0,
        random_source: random.Random | None = None,
        suppress_microphone_while_speaking: bool = True,
        instruction_factory: Callable[[], str] | None = None,
        proactive_idle_seconds: float = 0.0,
    ) -> None:
        self._client = client
        self._audio_source = audio_source
        self._audio_sink = audio_sink
        self._presenter = presenter
        self._registry = registry
        self._base_config = session_config
        self._clock: Clock = clock or SystemClock()
        self._backoff = Backoff(backoff_policy, random_source=random_source)
        self._healthy_after = healthy_session_seconds

        # Rebuilds the system instruction per connect, so the prompt carries
        # the current time and tool roster rather than boot-time snapshots.
        self._instruction_factory = instruction_factory

        # The loop running the engine, captured at run() start so timer threads
        # (reminders, monitors) can inject speech safely from outside it.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._alert_tasks: set[asyncio.Task[None]] = set()

        self._dispatcher = ToolDispatcher(
            registry, presenter, system_message=self.post_system_message
        )
        self._playback = PlaybackBuffer(audio_sink.format or SPEAKER_FORMAT)
        self._stop = asyncio.Event()
        self._resumption_handle: str | None = session_config.resumption_handle
        self._state = ConversationState.STARTING
        self._sessions_started = 0
        # The live session, exposed only so typed input can reach it. Cleared
        # on teardown so a stale handle can never be written to a dead socket.
        self._session: RealtimeSession | None = None

        # The microphone gate. Without it the assistant hears itself through
        # the speakers, the service reads that as the user barging in, and the
        # reply is cut off after a word or two.
        self._suppress_while_speaking = suppress_microphone_while_speaking
        self._muted = False
        self._quiet_until = 0.0

        # Proactive check-ins: after this much user silence, inject one
        # [PROACTIVE_CHECK]. Armed by user activity (and by startup) and
        # disarmed on firing, so an away user gets ONE check-in per exchange,
        # never a drumbeat of them. Zero disables the whole behaviour.
        self._proactive_idle_s = proactive_idle_seconds
        self._last_activity = 0.0
        self._proactive_armed = False

    # -------------------------------------------------------- microphone gate

    @property
    def muted(self) -> bool:
        """True when the local microphone is being held shut deliberately."""
        return self._muted

    def set_muted(self, muted: bool) -> bool:
        """Open or close the local microphone. Returns the resulting state."""
        self._muted = muted
        self._presenter.notice("Microphone muted." if muted else "Microphone live.")
        return self._muted

    def toggle_mute(self) -> bool:
        return self.set_muted(not self._muted)

    def _hold_microphone(self) -> None:
        """Keep the gate shut for a moment; called while speech is in flight."""
        self._quiet_until = self._clock.monotonic() + _ECHO_TAIL_S

    def _microphone_is_gated(self) -> bool:
        if self._muted:
            return True
        if not self._suppress_while_speaking:
            return False
        return self._clock.monotonic() < self._quiet_until

    # ------------------------------------------------------------------ state

    @property
    def state(self) -> ConversationState:
        return self._state

    @property
    def sessions_started(self) -> int:
        """How many connections have been opened. Used by tests and the CLI."""
        return self._sessions_started

    @property
    def resumption_handle(self) -> str | None:
        """The newest handle, replayed on the next connect."""
        return self._resumption_handle

    def _set_state(self, state: ConversationState) -> None:
        if state is self._state:
            return  # Never emit a transition that did not happen.
        self._state = state
        try:
            self._presenter.state_changed(state)
        except Exception:  # noqa: BLE001 - display failures never reach the audio path
            _log.exception("presenter raised on state change")

    def request_stop(self) -> None:
        """Ask the engine to finish the current session and return."""
        self._stop.set()

    # -------------------------------------------------------------- supervisor

    async def run(self, *, max_sessions: int | None = None) -> None:
        """Keep a session alive until stopped.

        ``max_sessions`` bounds how many connections are attempted, which is
        what lets the offline self-test and the tests terminate deterministically.
        """
        self._set_state(ConversationState.STARTING)
        self._loop = asyncio.get_running_loop()
        # Startup counts as activity: a user who starts the assistant and goes
        # quiet deserves one check-in even before ever speaking.
        self._note_user_activity()
        try:
            while not self._stop.is_set():
                if max_sessions is not None and self._sessions_started >= max_sessions:
                    break

                started_at = self._clock.monotonic()
                self._sessions_started += 1
                try:
                    self._set_state(ConversationState.CONNECTING)
                    await self._run_session()
                except asyncio.CancelledError:
                    raise
                except FatalSessionError as exc:
                    # Reconnecting cannot fix this. Say so and stop.
                    self._presenter.problem(str(exc))
                    _log.error("fatal session error: %s", exc)
                    break
                except StaleResumptionError as exc:
                    # Recoverable, but only cold: drop the handle, retry at once.
                    _log.info("dropping stale resumption handle: %s", exc)
                    self._resumption_handle = None
                    self._presenter.notice("Resuming failed; reconnecting fresh.")
                    continue
                except Exception as exc:  # noqa: BLE001 - drops are routine here
                    cause = _root_cause(exc)
                    _log.warning("session ended: %s: %s", type(cause).__name__, cause)
                else:
                    _log.info("session closed cleanly")

                if self._stop.is_set():
                    break

                # A session that lasted a while was healthy; the next failure
                # should back off from scratch rather than inherit a long delay.
                if self._clock.monotonic() - started_at >= self._healthy_after:
                    self._backoff.reset()

                if max_sessions is not None and self._sessions_started >= max_sessions:
                    break

                delay = self._backoff.next_delay()
                self._set_state(ConversationState.RECONNECTING)
                self._presenter.notice(f"Reconnecting in {delay:.1f}s...")
                await self._clock.sleep(delay)
        finally:
            self._set_state(ConversationState.STOPPED)

    # ----------------------------------------------------------------- session

    def _build_config(self) -> SessionConfig:
        """Assemble the config for the next connection.

        Rebuilt per connect so the newest resumption handle and the live tool
        roster are always what gets sent.
        """
        from dataclasses import replace

        instruction = self._base_config.system_instruction
        if self._instruction_factory is not None:
            try:
                instruction = self._instruction_factory()
            except Exception:  # noqa: BLE001 - a broken prompt step must not block connecting
                _log.exception("instruction factory failed; using the base instruction")

        return replace(
            self._base_config,
            tools=tuple(self._registry.specs()),
            resumption_handle=self._resumption_handle,
            system_instruction=instruction,
        )

    async def _run_session(self) -> None:
        """Own exactly one connection, from open to teardown."""
        config = self._build_config()
        async with self._client.connect(config) as session:
            self._presenter.notice("Connected.")
            self._set_state(ConversationState.LISTENING)
            self._session = session
            try:
                async with asyncio.TaskGroup() as group:
                    group.create_task(self._pump_microphone(session), name="uplink")
                    group.create_task(self._pump_speaker(), name="playback")
                    group.create_task(self._pump_events(session, group), name="downlink")
                    group.create_task(self._pump_proactive(session), name="proactive")
            except BaseExceptionGroup as group_error:
                # A task group always reports failures wrapped. Unwrap them, or
                # the supervisor's transient/fatal handlers never match and a
                # rejected credential looks exactly like a dropped socket.
                real_failures = [
                    leaf
                    for leaf in _flatten(group_error)
                    if not isinstance(leaf, _SessionClosed)
                ]
                if not real_failures:
                    return  # The event stream simply ran out: a clean close.
                raise real_failures[0] from group_error
            finally:
                self._session = None

    async def _pump_microphone(self, session: RealtimeSession) -> None:
        """Stream microphone audio up for as long as the session lives."""
        async with self._audio_source.stream() as frames:
            async for chunk in frames:
                if self._stop.is_set():
                    return
                # Dropped, not buffered: stale audio from while the assistant
                # was talking is worse than no audio, and delivering it late
                # would interrupt whatever it says next.
                if self._microphone_is_gated():
                    continue
                await session.send_audio(chunk)

    async def _pump_speaker(self) -> None:
        """Play queued speech slices, tracking when speech starts and stops."""
        async with self._audio_sink.open():
            while True:
                chunk = await self._playback.next_slice(timeout=_SPEECH_END_TIMEOUT_S)
                if chunk is None:
                    # Queue went quiet: the assistant has finished talking.
                    if self._state is ConversationState.SPEAKING:
                        self._set_state(ConversationState.LISTENING)
                    continue
                self._set_state(ConversationState.SPEAKING)
                # Renewed per slice, so the gate stays shut for the whole
                # utterance however long it runs, and reopens shortly after.
                self._hold_microphone()
                await self._audio_sink.write(chunk)
                self._hold_microphone()

    def _note_user_activity(self) -> None:
        self._last_activity = self._clock.monotonic()
        self._proactive_armed = self._proactive_idle_s > 0

    async def _pump_proactive(self, session: RealtimeSession) -> None:
        """One caring check-in per exchange, after enough user silence."""
        if self._proactive_idle_s <= 0:
            return
        interval = max(self._proactive_idle_s / 4, 0.5)
        while True:
            await self._clock.sleep(interval)
            if not self._proactive_armed:
                continue
            idle = self._clock.monotonic() - self._last_activity
            if idle < self._proactive_idle_s:
                continue
            self._proactive_armed = False  # re-armed only by real user activity
            minutes = int(idle // 60)
            import datetime as _dt

            now = _dt.datetime.now().strftime("%H:%M")
            try:
                await session.send_text(
                    f"[PROACTIVE_CHECK] The user has been silent for about "
                    f"{minutes} minute(s). The time is {now}. Say something "
                    "genuinely useful, timely, or caring in 1-3 short "
                    "sentences, in his language. Do not call tools. Never "
                    "read this tag aloud."
                )
                self._set_state(ConversationState.THINKING)
            except Exception:  # noqa: BLE001 - a failed check-in is not an emergency
                _log.debug("proactive check-in failed to send", exc_info=True)

    async def _pump_events(self, session: RealtimeSession, group: asyncio.TaskGroup) -> None:
        """Translate session events into state, audio, and tool runs."""
        events: AsyncIterator[SessionEvent] = session.events()
        async for event in events:
            await self._handle_event(event, session, group)
            if self._stop.is_set():
                break
        # Ending the stream must tear down the sibling pumps, which are
        # otherwise waiting on a socket and a device that will never speak again.
        raise _SessionClosed

    async def _handle_event(
        self,
        event: SessionEvent,
        session: RealtimeSession,
        group: asyncio.TaskGroup,
    ) -> None:
        match event:
            case AudioDelta(pcm=pcm):
                if pcm:
                    # Shut the gate the moment speech is queued, not when the
                    # first slice reaches the speaker - the microphone must
                    # already be closed by then.
                    self._hold_microphone()
                    await self._playback.feed(pcm)

            case Interrupted():
                # Everything already queued is now stale speech; drop it so the
                # assistant falls silent within one slice.
                dropped = self._playback.clear()
                _log.debug("interrupted: dropped %d queued slices", dropped)
                self._set_state(ConversationState.LISTENING)

            case UserTranscript(text=text, is_final=True):
                if text.strip():
                    self._note_user_activity()
                    self._presenter.user_said(text.strip())

            case AssistantTranscript(text=text, is_final=True):
                if text.strip():
                    self._presenter.assistant_said(text.strip())

            case ToolCallsRequested(calls=calls):
                self._set_state(ConversationState.THINKING)
                # Run tools off the event loop's critical path so audio and
                # further events keep flowing while a tool works.
                group.create_task(
                    self._run_tools_and_reply(calls, session),
                    name="tools",
                )

            case TurnComplete():
                if self._state is ConversationState.THINKING:
                    self._set_state(ConversationState.LISTENING)

            case SessionResumptionUpdate(handle=handle, resumable=resumable):
                if resumable and handle:
                    self._resumption_handle = handle

            case _:
                # Partial transcripts and anything an adapter adds later.
                pass

    async def _run_tools_and_reply(
        self, calls: Sequence[ToolCall], session: RealtimeSession
    ) -> None:
        """Execute tool calls and hand the outcomes back to the model."""
        try:
            invocations = await self._dispatcher.dispatch_all(calls)
            await session.send_tool_results(invocations)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a tool reply must not kill the session
            _log.exception("failed to return tool results")

    # ------------------------------------------------------------------ manual

    async def send_text(self, text: str) -> bool:
        """Inject a typed message into the live conversation.

        Returns ``False`` when there is no session to send it to, so a caller
        can tell the user their message was not delivered. Silently dropping a
        command the user typed is worse than admitting the link is down.
        """
        session = self._session
        if session is None or not text.strip():
            return False
        self._note_user_activity()
        self._set_state(ConversationState.THINKING)
        await session.send_text(text, end_of_turn=True)
        return True

    def post_system_message(self, text: str) -> None:
        """Inject a system-authored line into the conversation. Thread-safe.

        This is how a reminder firing on a timer thread gets *spoken*: the text
        is delivered into the live session as an injected instruction, which the
        personality's protocols tell the model to relay naturally. When nothing
        can speak it, it still reaches the presenter - an alert must never
        vanish because the session happened to be reconnecting.
        """
        loop = self._loop
        if loop is None or loop.is_closed():
            self._presenter.notice(text)
            return

        def _schedule() -> None:
            task = asyncio.ensure_future(self._deliver_system_message(text))
            # Hold a reference until done, or the task can be garbage-collected
            # mid-flight and the alert silently dropped.
            self._alert_tasks.add(task)
            task.add_done_callback(self._alert_tasks.discard)

        try:
            loop.call_soon_threadsafe(_schedule)
        except RuntimeError:
            self._presenter.notice(text)

    async def _deliver_system_message(self, text: str) -> None:
        # Deliberately NOT send_text: that marks user activity, and a system
        # alert re-arming the proactive timer would make the assistant answer
        # its own check-ins forever.
        session = self._session
        if session is None or not text.strip():
            self._presenter.notice(text)
            return
        try:
            await session.send_text(text, end_of_turn=True)
            self._set_state(ConversationState.THINKING)
        except Exception:  # noqa: BLE001 - an alert must never kill the session
            _log.exception("failed to deliver a system message")
            self._presenter.notice(text)

    async def send_voice_clip(self, pcm: bytes) -> bool:
        """Send one recorded utterance and close the turn.

        This is the press-to-talk path: a browser records a whole clip, then
        hands it over in one piece. It is streamed up in microphone-sized
        chunks rather than as a single write, so a long clip cannot monopolise
        the uplink, and then explicitly marked complete - a clip has no
        trailing silence for activity detection to notice.

        Returns ``False`` when there is no session to send to, so the caller
        can tell the user their recording was not delivered.
        """
        session = self._session
        if session is None or not pcm:
            return False

        chunk_bytes = self._base_config.input_format or MICROPHONE_FORMAT
        step = chunk_bytes.bytes_for_duration(_UPLINK_CHUNK_MS)
        for chunk in iter_frames(pcm, step):
            await session.send_audio(chunk)
        await session.end_audio_turn()

        self._note_user_activity()
        self._set_state(ConversationState.THINKING)
        _log.info(
            "sent a %.1fs voice clip from a dashboard client",
            chunk_bytes.duration_ms(len(pcm)) / 1000.0,
        )
        return True

    def interrupt(self) -> int:
        """Stop the assistant talking immediately. Returns slices discarded."""
        dropped = self._playback.clear()
        if self._state is ConversationState.SPEAKING:
            self._set_state(ConversationState.LISTENING)
        return dropped


async def cancel_and_wait(task: asyncio.Task[object]) -> None:
    """Cancel a task and await its finish, ignoring the cancellation."""
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
