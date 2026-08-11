"""The dashboard hub: fan-out, replay, and command relay.

The hub is deliberately separable from the web framework, so these run with no
server, no socket and no HTTP client.
"""

from __future__ import annotations

import asyncio
from typing import Any

from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.core.conversation import ConversationState
from muharraqi.core.ports import Presenter


class FakeSocket:
    """Records what a browser would have received."""

    def __init__(self, *, fail: bool = False) -> None:
        self.received: list[dict[str, Any]] = []
        self._fail = fail

    async def send_json(self, data: Any) -> None:
        if self._fail:
            raise ConnectionResetError("browser went away")
        self.received.append(data)


def test_the_hub_satisfies_the_presenter_port() -> None:
    """It is handed to the engine as a presenter, so it must actually be one."""
    assert isinstance(DashboardHub(), Presenter)


def test_events_reach_every_connected_browser() -> None:
    async def scenario() -> tuple[FakeSocket, FakeSocket]:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        first, second = FakeSocket(), FakeSocket()
        await hub.attach(first)
        await hub.attach(second)

        hub.assistant_said("Good evening.")
        await asyncio.sleep(0)  # let the queued broadcast run
        await asyncio.sleep(0)
        return first, second

    first, second = asyncio.run(scenario())
    for socket in (first, second):
        assert {"type": "log", "speaker": "jarvis", "text": "Good evening."} in socket.received


def test_a_new_browser_is_replayed_the_recent_transcript() -> None:
    """Refreshing the page must not lose the conversation so far."""

    async def scenario() -> FakeSocket:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        hub.user_said("first question")
        hub.assistant_said("first answer")
        hub.state_changed(ConversationState.LISTENING)

        latecomer = FakeSocket()
        await hub.attach(latecomer)
        return latecomer

    latecomer = asyncio.run(scenario())
    texts = [m.get("text") for m in latecomer.received]
    assert "first question" in texts
    assert "first answer" in texts
    # Current state arrives first so the page paints correctly before history.
    assert latecomer.received[0] == {"type": "state", "value": "listening"}


def test_a_dead_browser_is_dropped_without_disturbing_the_others() -> None:
    async def scenario() -> tuple[DashboardHub, FakeSocket]:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        healthy = FakeSocket()
        broken = FakeSocket(fail=True)
        await hub.attach(healthy)
        await hub.attach(broken)

        hub.notice("still here")
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return hub, healthy

    hub, healthy = asyncio.run(scenario())
    assert any(m.get("text") == "still here" for m in healthy.received)
    assert hub.client_count == 1  # the broken one was discarded


def test_a_typed_command_is_relayed_and_echoed() -> None:
    async def scenario() -> tuple[list[str], FakeSocket, bool]:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        socket = FakeSocket()
        await hub.attach(socket)

        delivered_texts: list[str] = []

        async def accept(text: str) -> bool:
            delivered_texts.append(text)
            return True

        hub.on_command = accept
        ok = await hub.submit_command("what is the time")
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return delivered_texts, socket, ok

    delivered, socket, ok = asyncio.run(scenario())
    assert ok is True
    assert delivered == ["what is the time"]
    # Echoed straight back, so the user sees their words without waiting for
    # the service to transcribe them.
    assert any(m.get("speaker") == "user" for m in socket.received)


def test_an_undeliverable_command_is_not_echoed_as_though_it_worked() -> None:
    """Honesty: if the engine could not take it, do not show it as sent."""

    async def scenario() -> tuple[bool, FakeSocket]:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        socket = FakeSocket()
        await hub.attach(socket)

        async def refuse(text: str) -> bool:
            return False

        hub.on_command = refuse
        ok = await hub.submit_command("this goes nowhere")
        await asyncio.sleep(0)
        return ok, socket

    ok, socket = asyncio.run(scenario())
    assert ok is False
    assert not any(m.get("speaker") == "user" for m in socket.received)


def test_publishing_with_no_browsers_is_harmless() -> None:
    hub = DashboardHub()
    hub.state_changed(ConversationState.SPEAKING)  # no loop bound, no clients
    assert hub.client_count == 0


def test_a_voice_message_is_relayed_and_announced() -> None:
    """Second tap on the mic: the clip reaches the engine and the page says so."""
    hub = DashboardHub()
    socket = FakeSocket()
    received: list[bytes] = []

    async def accept(pcm: bytes) -> bool:
        received.append(pcm)
        return True

    hub.on_voice = accept

    async def scenario() -> None:
        hub.bind_loop(asyncio.get_running_loop())
        await hub.attach(socket)
        assert await hub.submit_voice(b"\x01\x02" * 8000, seconds=1.0) is True
        await asyncio.sleep(0.05)  # let the queued broadcast run

    asyncio.run(scenario())

    assert received == [b"\x01\x02" * 8000]
    assert any("voice message" in entry.get("text", "") for entry in socket.received)


def test_an_undelivered_voice_message_is_not_announced_as_sent() -> None:
    """No live session means no message; the page must not claim otherwise."""
    hub = DashboardHub()
    socket = FakeSocket()

    async def refuse(pcm: bytes) -> bool:
        return False

    hub.on_voice = refuse

    async def scenario() -> None:
        hub.bind_loop(asyncio.get_running_loop())
        await hub.attach(socket)
        assert await hub.submit_voice(b"\x01\x02" * 8000, seconds=1.0) is False
        await asyncio.sleep(0.05)

    asyncio.run(scenario())

    assert not any("voice message" in entry.get("text", "") for entry in socket.received)


def test_voice_with_no_handler_is_refused_rather_than_dropped() -> None:
    """An unwired hub must report failure, not pretend to have delivered."""
    hub = DashboardHub()
    assert asyncio.run(hub.submit_voice(b"\x01\x02", seconds=0.1)) is False


def test_a_taken_port_is_one_clear_sentence_not_a_traceback() -> None:
    """The failure mode from the field: a second instance on the same port."""
    import socket

    import pytest

    from muharraqi.adapters.dashboard.server import DashboardServer
    from muharraqi.core.errors import ConfigurationError

    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        holder.bind(("127.0.0.1", 0))
        taken_port = holder.getsockname()[1]
        server = DashboardServer(DashboardHub(), port=taken_port)

        with pytest.raises(ConfigurationError, match="already in use"):
            asyncio.run(server.serve())
    finally:
        holder.close()
