"""Voice and main dashboard use the same phone workflow, without hardware tests."""

from __future__ import annotations

import asyncio

from muharraqi.adapters.audio.offline import CapturingSink, SilentSource
from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.adapters.realtime.scripted import ScriptedClient
from muharraqi.app import cli, phone
from muharraqi.app.container import connect_dashboard
from muharraqi.core.conversation import ToolCallsRequested, UserTranscript
from muharraqi.core.ports import SessionConfig
from muharraqi.core.tools import ToolCall, ToolSpec
from muharraqi.kernel.engine import ConversationEngine
from muharraqi.tools.android_task import tool as phone_tool
from muharraqi.tools.registry import RegisteredTool, ToolRegistry


def test_phone_launcher_defaults_to_main_voice_dashboard(monkeypatch):
    forwarded = []
    monkeypatch.setattr(cli, "main", lambda args: forwarded.append(args) or 0)
    assert phone.main(["--port", "9876", "--no-browser"]) == 0
    assert forwarded == [["--dashboard", "--dashboard-port", "9876", "--no-browser"]]


def test_silent_board_requires_explicit_opt_in(monkeypatch):
    served = []

    async def silent(port):
        served.append(port)

    monkeypatch.setattr(phone, "serve", silent)
    monkeypatch.setattr(
        cli, "main", lambda args: (_ for _ in ()).throw(AssertionError("voice opened"))
    )
    assert phone.main(["--dashboard-only", "--port", "9000"]) == 0
    assert served == [9000]


def test_spoken_phone_commands_dispatch_while_microphone_keeps_streaming(monkeypatch):
    started, stopped, contexts = [], [], []

    class PhoneManager:
        def start(self, task, serial, steps, context):
            started.append(task)
            contexts.append(context)
            return {"id": "voice-job", "state": "running"}

        def stop_job(self, job_id):
            stopped.append(job_id)
            return {"id": "voice-job", "state": "stopped"}

    monkeypatch.setattr(phone_tool, "manager", PhoneManager())
    registry = ToolRegistry()
    registry.register(
        RegisteredTool(
            ToolSpec(name="android_task", description="Phone task"), phone_tool.android_task
        )
    )
    client = ScriptedClient(
        [
            [
                UserTranscript(text="افتح يوتيوب على الهاتف", is_final=True),
                ToolCallsRequested(
                    calls=(
                        ToolCall(
                            id="1",
                            name="android_task",
                            arguments={"action": "start", "task": "افتح يوتيوب على الهاتف"},
                        ),
                    )
                ),
                UserTranscript(text="أوقف مهمة الهاتف", is_final=True),
                ToolCallsRequested(
                    calls=(
                        ToolCall(
                            id="2",
                            name="android_task",
                            arguments={"action": "stop", "job_id": "voice-job"},
                        ),
                    )
                ),
            ]
        ],
        gap_seconds=0.1,
        linger_seconds=0.3,
    )
    engine = ConversationEngine(
        client=client,
        audio_source=SilentSource(block_frames=256),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=registry,
        session_config=SessionConfig(model="test", system_instruction="Test voice routing"),
    )
    hub = DashboardHub()
    connect_dashboard(hub, engine)
    assert hub.on_voice_status == engine.voice_status
    assert hub.on_voice_status()["microphone_streaming"] is False

    async def scenario():
        running = asyncio.create_task(engine.run(max_sessions=1))
        try:
            async with asyncio.timeout(2):
                while not started:
                    await asyncio.sleep(0.005)
            before = engine.voice_status()["chunks_sent"]
            await asyncio.sleep(0.04)
            state = hub.on_voice_status()
            assert state["mode"] == "hands_free"
            assert state["microphone_streaming"] is True
            assert state["chunks_sent"] > before
            assert not stopped  # The worker is still active, not blocking the uplink.
            contexts[0].alert("مهمة الهاتف تحتاج مراجعتك")
            await asyncio.wait_for(running, timeout=3)
        finally:
            engine.request_stop()
            if not running.done():
                await running

    asyncio.run(scenario())
    assert started == ["افتح يوتيوب على الهاتف"]
    assert stopped == ["voice-job"]
    assert any("تحتاج مراجعتك" in text for text in client.sessions[0].text_sent)
    assert len(client.sessions[0].tool_results) == 2
    assert all(not reply.result.failed for reply in client.sessions[0].tool_results)
    assert engine.voice_status()["microphone_streaming"] is False


def test_muting_is_reflected_in_real_voice_status():
    engine = ConversationEngine(
        client=ScriptedClient([[]]),
        audio_source=SilentSource(),
        audio_sink=CapturingSink(),
        presenter=RecordingPresenter(),
        registry=ToolRegistry(),
        session_config=SessionConfig(model="test", system_instruction="Test voice status"),
    )
    assert engine.voice_status()["connected"] is False
    engine.set_muted(True)
    assert engine.voice_status()["muted"] is True
    assert engine.voice_status()["microphone_streaming"] is False
