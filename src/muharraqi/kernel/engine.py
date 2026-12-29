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
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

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
from muharraqi.kernel.phone_reply import PhoneReplyGate
from muharraqi.kernel.playback import PlaybackBuffer
from muharraqi.tools.registry import ToolRegistry

__all__ = ["ConversationEngine", "SystemClock"]

_log = logging.getLogger(__name__)


def _join_transcript(buffer: str, chunk: str) -> str:
    """Append a streamed transcript chunk, keeping words apart.

    Some services put the spacing inside the chunk, some do not; gluing two
    non-space boundaries would run words together (``يا هلاومرحبا``), so a
    single space is inserted only when both sides lack one.
    """
    if buffer and not buffer[-1].isspace() and chunk[:1] and not chunk[0].isspace():
        return buffer + " " + chunk
    return buffer + chunk


def _clean_transcript(text: str) -> str:
    """Collapse whitespace so a coalesced turn reads as one tidy line."""
    return " ".join(text.split())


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
#: How long after the first connection opens before the greeting is sent -
#: enough for the session to settle, short enough to feel like "he noticed".
_BRIEFING_DELAY_S = 0.5
#: Push-to-talk: how long a session may sit in THINKING with no reply before
#: the idle watcher treats it as quiet. A model that has not answered in this
#: long is not going to; the session must not stay open on its promise.
_REPLY_GRACE_S = 15.0
#: Push-to-talk: speech buffered while a session is still connecting.
#: 16 kHz s16 mono is 32 KB/s, so this is roughly fifteen seconds of talking.
_PTT_BUFFER_LIMIT = 15 * 32_000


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
        suppress_microphone_while_speaking: bool = False,
        instruction_factory: Callable[[], str] | None = None,
        proactive_idle_seconds: float = 0.0,
        startup_briefing: Callable[[], str] | None = None,
        push_to_talk: bool = False,
        idle_close_seconds: float = 30.0,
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
            registry, presenter, system_message=self.post_system_message,
            phone_status=self.post_phone_status,
        )
        self._phone_reply = PhoneReplyGate() if "android_task" in registry else None
        self._playback = PlaybackBuffer(audio_sink.format or SPEAKER_FORMAT)
        self._stop = asyncio.Event()
        self._resumption_handle: str | None = session_config.resumption_handle
        self._state = ConversationState.STARTING
        self._sessions_started = 0
        # The live session, exposed only so typed input can reach it. Cleared
        # on teardown so a stale handle can never be written to a dead socket.
        self._session: RealtimeSession | None = None

        # Transcript coalescing. The service streams a turn word by word; we
        # accumulate the words of the current turn and show them as ONE
        # growing message, finishing the turn (one journal line, one console
        # line, one committed bubble) at a speaker switch or turn boundary.
        self._tx_speaker: str | None = None
        self._tx_buffer: str = ""

        # The microphone gate. Without it the assistant hears itself through
        # the speakers, the service reads that as the user barging in, and the
        # reply is cut off after a word or two.
        self._suppress_while_speaking = suppress_microphone_while_speaking
        self._muted = False
        self._last_microphone_send: float | None = None
        self._microphone_chunks_sent = 0
        self._quiet_until = 0.0

        # Proactive check-ins: after this much user silence, inject one
        # [PROACTIVE_CHECK]. Armed by user activity (and by startup) and
        # disarmed on firing, so an away user gets ONE check-in per exchange,
        # never a drumbeat of them. Zero disables the whole behaviour.
        self._proactive_idle_s = proactive_idle_seconds
        self._last_activity = 0.0
        self._proactive_armed = False

        # The greeting: a [STARTUP_BRIEFING] injected once, on the first
        # connection of a run, so the assistant speaks first when launched.
        # Never on reconnects - "Reconnected" is not "Good morning".
        self._startup_briefing = startup_briefing
        self._briefed = False

        # Push-to-talk. The microphone is open ONLY while the key is held, and
        # a session exists ONLY while there is something to say: it is opened
        # on the first press (or by a typed message, a dashboard clip, or a
        # reminder that must be spoken) and closed again after
        # ``idle_close_seconds`` of quiet. Speech that starts during the
        # connect handshake is buffered, not lost.
        self._ptt = push_to_talk
        self._idle_close_s = idle_close_seconds
        self._ptt_held = False
        self._ptt_pressed = asyncio.Event()   # set while the key is down
        self._wake = asyncio.Event()          # "open a session now"
        self._ptt_buffer: list[bytes] = []
        self._ptt_buffered_bytes = 0
        self._ptt_release_pending = False
        self._last_output = 0.0
        self._ptt_task: asyncio.Task[None] | None = None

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

    def voice_status(self) -> dict[str, object]:
        """Report real uplink activity, not just that a voice callback is wired."""
        recent = (self._session is not None and self._last_microphone_send is not None
                  and self._clock.monotonic() - self._last_microphone_send < 2.0)
        return {
            "enabled": True,
            "connected": self._session is not None,
            "state": self._state.value,
            "muted": self._muted,
            "mode": "push_to_talk" if self._ptt else "hands_free",
            "microphone_streaming": bool(recent and self._session is not None
                                         and not self._microphone_is_gated()
                                         and (not self._ptt or self._ptt_held)),
            "chunks_sent": self._microphone_chunks_sent,
        }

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
        if self._ptt:
            self._ptt_task = asyncio.ensure_future(self._pump_ptt_microphone())
            # The greeting needs one session at launch; it idles out afterwards.
            if self._startup_briefing is not None:
                self._wake.set()
        try:
            while not self._stop.is_set():
                if max_sessions is not None and self._sessions_started >= max_sessions:
                    break

                if self._ptt and not await self._wait_for_wake():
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
                    dropped = True
                else:
                    _log.info("session closed cleanly")
                    dropped = False

                if self._stop.is_set():
                    break

                # A session that lasted a while was healthy; the next failure
                # should back off from scratch rather than inherit a long delay.
                if self._clock.monotonic() - started_at >= self._healthy_after:
                    self._backoff.reset()

                if max_sessions is not None and self._sessions_started >= max_sessions:
                    break

                if self._ptt:
                    # A clean close is the idle timeout doing its job: go back
                    # to waiting for the key. A drop mid-conversation should
                    # reconnect, so the user is not left talking to nothing.
                    if dropped and self._recently_active():
                        self._wake.set()
                    else:
                        continue

                delay = self._backoff.next_delay()
                self._set_state(ConversationState.RECONNECTING)
                self._presenter.notice(f"Reconnecting in {delay:.1f}s...")
                await self._clock.sleep(delay)
        finally:
            if self._ptt_task is not None:
                await cancel_and_wait(self._ptt_task)
            self._set_state(ConversationState.STOPPED)

    def _recently_active(self) -> bool:
        quiet = self._clock.monotonic() - max(self._last_activity, self._last_output)
        return quiet < self._idle_close_s

    async def _wait_for_wake(self) -> bool:
        """PTT: block until something needs a session. False when stopping."""
        if self._wake.is_set():
            self._wake.clear()
            return True
        self._set_state(ConversationState.IDLE)
        waiter = asyncio.ensure_future(self._wake.wait())
        stopper = asyncio.ensure_future(self._stop.wait())
        try:
            await asyncio.wait({waiter, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for pending in (waiter, stopper):
                if not pending.done():
                    pending.cancel()
        if self._stop.is_set():
            return False
        self._wake.clear()
        return True

    async def _ensure_session(self, timeout: float = 12.0) -> RealtimeSession | None:
        """The live session, opening one on demand in push-to-talk mode."""
        if self._session is not None:
            return self._session
        if not self._ptt:
            return None
        self._wake.set()
        deadline = self._clock.monotonic() + timeout
        while self._session is None and self._clock.monotonic() < deadline:
            if self._stop.is_set():
                return None
            await asyncio.sleep(0.05)
        return self._session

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
        if self._phone_reply is not None:
            self._phone_reply = PhoneReplyGate()  # No stale audio/results across reconnects.
        config = self._build_config()
        async with self._client.connect(config) as session:
            self._presenter.notice("Connected.")
            self._set_state(ConversationState.LISTENING)
            self._session = session
            self._last_output = self._clock.monotonic()
            try:
                async with asyncio.TaskGroup() as group:
                    if self._ptt:
                        # The microphone lives outside the session in PTT
                        # mode; hand over whatever was said while connecting.
                        await self._flush_ptt(session)
                        group.create_task(self._watch_ptt_idle(), name="idle")
                    else:
                        group.create_task(self._pump_microphone(session), name="uplink")
                    group.create_task(self._pump_speaker(), name="playback")
                    group.create_task(self._pump_events(session, group), name="downlink")
                    group.create_task(self._pump_proactive(session), name="proactive")
                    group.create_task(self._watch_stop(), name="stop")
                    if self._startup_briefing is not None and not self._briefed:
                        group.create_task(self._send_startup_briefing(), name="briefing")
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

    async def _watch_stop(self) -> None:
        """Tear down a live session promptly when shutdown is requested."""
        await self._stop.wait()
        raise _SessionClosed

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
                self._last_microphone_send = self._clock.monotonic()
                self._microphone_chunks_sent += 1

    async def _pump_speaker(self) -> None:
        """Play queued speech slices, tracking when speech starts and stops."""
        async with self._audio_sink.open():
            while True:
                chunk = await self._playback.next_slice(timeout=_SPEECH_END_TIMEOUT_S)
                if chunk is None:
                    # Queue went quiet: the assistant has finished talking.
                    if self._state is ConversationState.SPEAKING:
                        self._set_state(ConversationState.LISTENING)
                        self._last_output = self._clock.monotonic()
                    continue
                self._set_state(ConversationState.SPEAKING)
                # Renewed per slice, so the gate stays shut for the whole
                # utterance however long it runs, and reopens shortly after.
                self._hold_microphone()
                await self._audio_sink.write(chunk)
                self._hold_microphone()

    async def _send_startup_briefing(self) -> None:
        """Speak first, once: the greeting the personality's protocol expects.

        A short settle delay lets the session finish opening; the briefing
        text is built at that moment (live reminder counts, restart marker).
        A broken briefing must never take the session down with it.
        """
        await asyncio.sleep(_BRIEFING_DELAY_S)
        if self._briefed or self._startup_briefing is None:
            return
        self._briefed = True
        try:
            text = self._startup_briefing()
        except Exception:  # noqa: BLE001 - a greeting must never kill the session
            _log.exception("startup briefing could not be built")
            return
        if text.strip():
            await self._deliver_system_message(text)

    # ----------------------------------------------------------- push-to-talk

    def press_to_talk(self) -> None:
        """The key went down. Thread-safe: called from the hotkey listener."""
        self._from_any_thread(self._on_ptt_press)

    def release_to_talk(self) -> None:
        """The key came up. Thread-safe: called from the hotkey listener."""
        self._from_any_thread(self._on_ptt_release)

    def _from_any_thread(self, action: Callable[[], None]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):  # loop shutting down: a late key is meaningless
            loop.call_soon_threadsafe(action)

    def _on_ptt_press(self) -> None:
        if self._ptt_held or self._stop.is_set():
            return
        self._ptt_held = True
        self._ptt_release_pending = False
        self._note_user_activity()
        self._interrupt_for_ptt()
        self._wake.set()
        self._ptt_pressed.set()
        self._presenter.notice("Push-to-talk: listening.")

    def _on_ptt_release(self) -> None:
        if not self._ptt_held:
            return
        self._ptt_held = False
        self._ptt_pressed.clear()
        self._presenter.notice("Push-to-talk: released.")

    def _interrupt_for_ptt(self) -> None:
        """Pressing the key while he talks means 'stop, my turn'."""
        if self._state is ConversationState.SPEAKING:
            self.interrupt()

    async def _pump_ptt_microphone(self) -> None:
        """PTT mode: the microphone is open ONLY while the key is held.

        Lives for the whole run, outside any session, so speech that starts
        during the connect handshake is buffered and handed over on connect
        instead of being lost.
        """
        while not self._stop.is_set():
            await self._ptt_pressed.wait()
            try:
                async with self._audio_source.stream() as frames:
                    async for chunk in frames:
                        if not self._ptt_held or self._stop.is_set():
                            break
                        await self._uplink_ptt(chunk)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - a device hiccup must not end push-to-talk
                _log.exception("push-to-talk microphone failed; will retry on next press")
                self._ptt_pressed.clear()
                self._ptt_held = False
                continue
            await self._end_ptt_turn()

    async def _uplink_ptt(self, chunk: bytes) -> None:
        session = self._session
        if session is None:
            if self._ptt_buffered_bytes < _PTT_BUFFER_LIMIT:
                self._ptt_buffer.append(chunk)
                self._ptt_buffered_bytes += len(chunk)
            return
        await self._flush_ptt(session)
        await session.send_audio(chunk)
        self._last_microphone_send = self._clock.monotonic()
        self._microphone_chunks_sent += 1

    async def _flush_ptt(self, session: RealtimeSession) -> None:
        """Hand buffered speech to a freshly opened session, closing the turn
        if the key was already released while we were still connecting."""
        if self._ptt_buffer:
            buffered, self._ptt_buffer, self._ptt_buffered_bytes = self._ptt_buffer, [], 0
            for chunk in buffered:
                await session.send_audio(chunk)
                self._last_microphone_send = self._clock.monotonic()
                self._microphone_chunks_sent += 1
        if self._ptt_release_pending:
            self._ptt_release_pending = False
            await session.end_audio_turn()
            self._set_state(ConversationState.THINKING)

    async def _end_ptt_turn(self) -> None:
        """The key came up: the utterance is complete, let the model answer."""
        session = self._session
        if session is None:
            self._ptt_release_pending = True  # closed on connect, by _flush_ptt
            return
        try:
            await self._flush_ptt(session)
            await session.end_audio_turn()
            self._set_state(ConversationState.THINKING)
        except Exception:  # noqa: BLE001 - the session supervisor owns failures
            _log.exception("could not close the push-to-talk turn")
        self._note_user_activity()

    async def _watch_ptt_idle(self) -> None:
        """Close the session after enough quiet: no key, no speech, no reply."""
        interval = max(min(self._idle_close_s / 4, 1.0), 0.05)
        while True:
            await self._clock.sleep(interval)
            if self._ptt_held or self._ptt_release_pending:
                continue
            if self._state is ConversationState.SPEAKING:
                continue
            if self._state is ConversationState.THINKING and (
                self._clock.monotonic() - self._last_activity < _REPLY_GRACE_S
            ):
                continue  # a reply is on its way; give it a fair chance
            if not self._recently_active():
                self._presenter.notice("Quiet for a while - closing the session until you press.")
                raise _SessionClosed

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
                if self._phone_reply is not None:
                    self._phone_reply.feed_audio(pcm)
                    return
                if pcm:
                    # Shut the gate the moment speech is queued, not when the
                    # first slice reaches the speaker - the microphone must
                    # already be closed by then.
                    self._hold_microphone()
                    await self._playback.feed(pcm)

            case Interrupted():
                if self._phone_reply is not None:
                    self._phone_reply.clear()
                # Everything already queued is now stale speech; drop it so the
                # assistant falls silent within one slice. Whatever was said up
                # to the cut is a finished turn - commit it.
                self._flush_transcript()
                dropped = self._playback.clear()
                _log.debug("interrupted: dropped %d queued slices", dropped)
                self._set_state(ConversationState.LISTENING)

            case UserTranscript(text=text, is_final=final):
                if self._phone_reply is not None:
                    self._phone_reply.new_user()
                self._on_transcript("user", text, final)

            case AssistantTranscript(text=text, is_final=final):
                if self._phone_reply is not None:
                    self._phone_reply.feed_text(text)
                    return
                self._on_transcript("assistant", text, final)

            case ToolCallsRequested(calls=calls):
                if self._phone_reply is not None and self._guard_phone_calls(calls):
                    self._phone_reply.begin()
                self._set_state(ConversationState.THINKING)
                # Run tools off the event loop's critical path so audio and
                # further events keep flowing while a tool works.
                group.create_task(
                    self._run_tools_and_reply(calls, session),
                    name="tools",
                )

            case TurnComplete():
                if self._phone_reply is not None:
                    await self._release_phone_reply(session)
                # The turn is over: commit whatever streamed this turn as one
                # finished message before returning to listening.
                self._flush_transcript()
                if self._state is ConversationState.THINKING:
                    self._set_state(ConversationState.LISTENING)

            case SessionResumptionUpdate(handle=handle, resumable=resumable):
                if resumable and handle:
                    self._resumption_handle = handle

            case _:
                # Anything an adapter adds later.
                pass

    # ----------------------------------------------------- transcript coalescing

    def _on_transcript(self, speaker: str, text: str, final: bool) -> None:
        """Fold one streamed transcript chunk into the current turn.

        The service sends a turn as a run of chunks; we keep the running text
        and show it as ONE growing message. A chunk from a different speaker
        means the previous turn is over, so it is committed first. ``final``
        marks the last chunk of a turn (the scripted backend sends whole turns
        this way; the live service relies on the turn boundary instead).
        """
        if not text:
            return
        if self._tx_speaker is not None and self._tx_speaker != speaker:
            self._flush_transcript()
        self._tx_speaker = speaker
        self._tx_buffer = _join_transcript(self._tx_buffer, text)

        if speaker == "user":
            self._note_user_activity()

        growing = _clean_transcript(self._tx_buffer)
        if growing:
            with contextlib.suppress(Exception):
                self._presenter.transcript_delta(speaker, growing)
        if final:
            self._flush_transcript()

    def _flush_transcript(self) -> None:
        """Commit the buffered turn as one finished line, and clear it."""
        speaker, buffer = self._tx_speaker, _clean_transcript(self._tx_buffer)
        self._tx_speaker = None
        self._tx_buffer = ""
        if not buffer:
            return
        if speaker == "user":
            self._presenter.user_said(buffer)
        else:
            self._presenter.assistant_said(buffer)

    async def _run_tools_and_reply(
        self, calls: Sequence[ToolCall], session: RealtimeSession
    ) -> None:
        """Execute tool calls and hand the outcomes back to the model."""
        try:
            invocations = await self._dispatcher.dispatch_all(calls)
            if self._phone_reply is not None and self._guard_phone_calls(calls):
                expected = self._phone_reply.results(invocations)
                # A trusted status, not a model-generated summary of a tap result.
                last = invocations[-1]
                invocations[-1] = replace(last, result=replace(
                    last.result, text=last.result.text + self._phone_speech_instruction(expected),
                ))
            await session.send_tool_results(invocations)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a tool reply must not kill the session
            _log.exception("failed to return tool results")

    @staticmethod
    def _guard_phone_calls(calls: Sequence[ToolCall]) -> bool:
        return any(
            (call.name == "android_task" and call.arguments.get("action") != "apps")
            or (call.name == "android_control" and call.arguments.get("action") not in {
                "status", "devices", "connect", "disconnect", "pair", "wireless_services",
                "enable_wireless", "read_screen", "playback_status", "list_apps", "screenshot",
            })
            for call in calls
        )

    @staticmethod
    def _phone_speech_instruction(expected: str) -> str:
        return "\n[PHONE_STATUS_SPEECH] Say EXACTLY this status, with no additions: " + expected

    async def _release_phone_reply(self, session: RealtimeSession) -> None:
        gate = self._phone_reply
        assert gate is not None
        if gate.allowed():
            if gate.text:
                self._on_transcript("assistant", gate.expected if gate.active else gate.text, True)
            for pcm in gate.audio:
                self._hold_microphone()
                await self._playback.feed(pcm)
            gate.clear()
        elif not gate.pending and gate.active and gate.expected and not gate.retry:
            gate.clear()
            gate.retry = True
            # One retry only. An inaccurate paraphrase never reaches the speaker.
            self._presenter.notice(gate.expected)
            await session.send_text(self._phone_speech_instruction(gate.expected))
        else:
            gate.clear()

    def post_phone_status(self, status: Mapping[str, Any]) -> None:
        """Worker-only status channel, separate from arbitrary tool alerts."""
        loop = self._loop
        if loop is None or loop.is_closed():
            self._presenter.notice(str(status.get("announcement", "نتيجة الهاتف غير مؤكدة.")))
            return

        def deliver() -> None:
            if self._phone_reply is None:
                return
            expected = self._phone_reply.status(status)
            self._playback.clear()
            self.post_system_message(self._phone_speech_instruction(expected))

        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(deliver)

    # ------------------------------------------------------------------ manual

    async def send_text(self, text: str) -> bool:
        """Inject a typed message into the live conversation.

        Returns ``False`` when there is no session to send it to, so a caller
        can tell the user their message was not delivered. Silently dropping a
        command the user typed is worse than admitting the link is down.
        """
        if not text.strip():
            return False
        session = await self._ensure_session()
        if session is None:
            return False
        self._note_user_activity()
        if self._phone_reply is not None:
            self._phone_reply.new_user()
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
        if not text.strip():
            return
        # In push-to-talk mode a reminder must still be SPOKEN: wake a session
        # for it. The idle watcher closes it again afterwards.
        session = await self._ensure_session()
        if session is None:
            self._presenter.notice(text)
            return
        self._last_output = self._clock.monotonic()  # keep the session up for the reply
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
        if not pcm:
            return False
        session = await self._ensure_session()
        if session is None:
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
        if self._phone_reply is not None:
            self._phone_reply.clear()
        dropped = self._playback.clear()
        if self._state is ConversationState.SPEAKING:
            self._set_state(ConversationState.LISTENING)
        return dropped


async def cancel_and_wait(task: asyncio.Task[object]) -> None:
    """Cancel a task and await its finish, ignoring the cancellation."""
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
