"""Neither text nor audio may confirm an unverified phone action."""

from __future__ import annotations

import asyncio
import json

import pytest

from muharraqi.adapters.audio.offline import CapturingSink, SilentSource
from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.adapters.realtime.scripted import ScriptedClient
from muharraqi.core.conversation import (
    AssistantTranscript,
    AudioDelta,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.ports import SessionConfig
from muharraqi.core.tools import ToolCall, ToolInvocation, ToolResult, ToolSpec
from muharraqi.kernel.engine import ConversationEngine
from muharraqi.kernel.phone_reply import PhoneReplyGate
from muharraqi.tools.android_control.tool import android_control
from muharraqi.tools.registry import RegisteredTool, ToolRegistry


@pytest.mark.parametrize("state", ["running", "waiting_confirmation", "blocked", "failed",
                                   "stopped", "stopping", "completed"])
def test_forged_success_never_passes_without_completed_and_evidence(state):
    gate = PhoneReplyGate()
    gate.status({"state": state, "verified": True, "verification": None,
                 "announcement": "ضغطت على مشاركة"})
    gate.feed_text("ضغطت على مشاركة")
    gate.feed_audio(b"fake audio")
    assert not gate.allowed()


def test_true_verified_status_allows_only_the_backend_announcement():
    gate = PhoneReplyGate()
    expected = gate.status({"state": "completed", "verified": True,
                            "verification": {"evidence": "Share menu is visible"}})
    gate.feed_text("Everything was sent to all contacts")
    assert not gate.allowed()
    gate.clear()
    gate.feed_text(expected)
    assert gate.allowed()


def test_inflight_phone_tool_discards_premature_audio_and_blocks_more():
    gate = PhoneReplyGate()
    gate.feed_text("ضغطت")
    gate.feed_audio(b"premature")
    gate.begin()
    assert gate.audio == [] and gate.text == ""
    gate.feed_text("تم")
    assert not gate.allowed()
    gate.results([ToolInvocation(ToolCall("1", "android_control"), ToolResult.failure("No tap"))])
    assert not gate.allowed()
    gate.feed_text(gate.expected)
    assert gate.allowed()


def test_new_user_cannot_reuse_previous_success_announcement():
    gate = PhoneReplyGate()
    gate.status({"state": "completed", "verified": True, "verification": {"evidence": "yes"}})
    gate.new_user()
    gate.begin()
    gate.feed_text("تم تنفيذ طلب الهاتف، وتأكدت من النتيجة على الشاشة.")
    assert not gate.allowed()


def test_audio_buffer_is_bounded_and_overflow_fails_closed():
    gate = PhoneReplyGate()
    gate.feed_audio(b"x" * 3_000_001)
    assert gate.audio == [] and not gate.allowed()


@pytest.mark.parametrize("verified", [False, True])
def test_voice_path_drops_premature_claim_and_requires_actual_status(verified):
    state = {
        "state": "completed" if verified else "running",
        "verified": verified,
        "verification": {"evidence": "Share menu visible"} if verified else None,
    }
    gate = PhoneReplyGate()
    expected = gate.status(state)
    registry = ToolRegistry()
    registry.register(RegisteredTool(
        ToolSpec("android_task", "Phone worker"),
        lambda a, c: ToolResult.ok(json.dumps(state)),
    ))
    registry.register(RegisteredTool(ToolSpec("android_control", "ADB"), android_control))
    presenter, sink = RecordingPresenter(), CapturingSink()
    premature = b"\x01\x00" * 480
    approved = b"\x02\x00" * 480
    client = ScriptedClient([[
        UserTranscript("اضغط مشاركة", is_final=True),
        AssistantTranscript("ضغطت على مشاركة", is_final=True),
        AudioDelta(premature),
        ToolCallsRequested((ToolCall("1", "android_task", {"action": "start", "task": "Share"}),)),
        AssistantTranscript("تم التنفيذ", is_final=True),
        AudioDelta(premature),
        TurnComplete(),
        AssistantTranscript(expected, is_final=True),
        AudioDelta(approved),
        TurnComplete(),
    ]], gap_seconds=0.06, linger_seconds=0.3)
    engine = ConversationEngine(
        client=client, audio_source=SilentSource(block_frames=256), audio_sink=sink,
        presenter=presenter, registry=registry,
        session_config=SessionConfig(model="test", system_instruction="phone"),
    )
    asyncio.run(engine.run(max_sessions=1))
    assert sink.written and b"\x01\x00" not in b"".join(sink.written)
    assert b"\x02\x00" in b"".join(sink.written)
    assert any("PHONE_STATUS_SPEECH" in t for t in client.sessions[0].text_sent)
    assert engine.voice_status()["chunks_sent"] > 0  # Buffering never closes the mic.


def test_ordinary_conversation_is_released_unchanged():
    gate = PhoneReplyGate()
    gate.feed_text("أهلا فيك")
    gate.feed_audio(b"hello")
    assert gate.allowed() and gate.text == "أهلا فيك"
