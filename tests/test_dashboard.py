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


def test_a_streaming_turn_is_published_as_a_transcript_then_committed() -> None:
    """The page grows ONE bubble from the transcript events, then the log
    commits it - so a spoken turn is a single filling-in message."""

    async def scenario() -> FakeSocket:
        hub = DashboardHub()
        hub.bind_loop(asyncio.get_running_loop())
        socket = FakeSocket()
        await hub.attach(socket)

        hub.transcript_delta("assistant", "Good")
        hub.transcript_delta("assistant", "Good evening")
        hub.assistant_said("Good evening, sir.")
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return socket

    socket = asyncio.run(scenario())
    transcripts = [m for m in socket.received if m.get("type") == "transcript"]
    assert transcripts[0] == {"type": "transcript", "speaker": "jarvis", "text": "Good"}
    assert transcripts[-1]["text"] == "Good evening"
    # The finished line still arrives as a normal log, which the page uses to
    # commit the live bubble rather than open a second one.
    assert {"type": "log", "speaker": "jarvis", "text": "Good evening, sir."} in socket.received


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


# ── the restored screens and their server ────────────────────────────────────


def _http(tmp_path, **kwargs):
    """A DashboardServer plus a fresh test client, or a skip without fastapi."""
    import pytest

    from muharraqi.adapters.dashboard.server import (
        DashboardServer,
        web_backend_available,
    )

    if not web_backend_available():
        pytest.skip("fastapi/uvicorn are not installed")
    from fastapi.testclient import TestClient

    hub = DashboardHub()
    server = DashboardServer(hub, data_root=tmp_path, **kwargs)
    return hub, server, TestClient(server._app)


_SCREEN_ROUTES = (
    "/dash", "/hub", "/live", "/answer", "/core", "/neural", "/brain",
    "/mesh", "/graph", "/network", "/2brain", "/mind", "/terminals",
    "/vault", "/radar", "/welcome", "/phone",
)


def test_every_screen_is_served_with_the_key(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    for route in _SCREEN_ROUTES:
        response = client.get(route, params={"key": server.token})
        assert response.status_code == 200, route
        assert "__TOKEN__" not in response.text, f"{route} leaked the placeholder"


def test_phone_routes_require_auth_and_custom_mutation_header(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    calls = []
    hub.on_phone = lambda params: calls.append(params) or {"state": "running"}
    hub.on_phone_screen = lambda job_id: b"jpeg-test"
    for route in ("/phone-data", "/api/phone/screen"):
        assert client.get(route).status_code == 401
    assert client.post("/api/phone", json={"action": "stop"}).status_code == 401
    client.get("/phone", params={"key": server.token})
    assert client.post("/api/phone", json={"action": "stop"}).status_code == 403
    assert calls == []
    response = client.post("/api/phone", headers={"X-Muharraqi-Phone": "1"},
                           json={"action": "approve", "job_id": "job", "token": "one-use"})
    assert response.status_code == 200
    assert calls[-1]["token"] == "one-use"
    assert response.headers["cache-control"] == "no-store"
    screen = client.get("/api/phone/screen?job_id=job")
    assert screen.content == b"jpeg-test" and screen.headers["cache-control"] == "no-store"


def test_phone_api_rejects_invalid_bodies_and_reports_blockers(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    headers = {"Authorization": f"Bearer {server.token}", "X-Muharraqi-Phone": "1"}
    assert client.post("/api/phone", json={}, headers=headers).status_code == 503
    hub.on_phone = lambda params: {"state": "idle"}
    assert client.post("/api/phone", json=[], headers=headers).status_code == 400
    assert client.post("/api/phone", content="not json", headers=headers).status_code == 400
    assert client.post("/api/phone", content="x" * 17000, headers=headers).status_code == 413
    def blocked(params):
        raise RuntimeError("phone unavailable")
    hub.on_phone = blocked
    response = client.post("/api/phone", json={"action": "start"}, headers=headers)
    assert response.status_code == 409 and response.json()["error"] == "phone unavailable"


def test_main_and_phone_share_voice_status_and_worker(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    hub.on_phone = lambda params: {"id": "shared-job", "state": "running"}
    hub.on_voice_status = lambda: {"enabled": True, "connected": True,
                                   "microphone_streaming": True, "muted": False}
    main = client.get("/dash", params={"key": server.token})
    assert 'id="main-phone-status"' in main.text and 'href="/phone"' in main.text
    phone = client.get("/phone")
    assert 'id="voice-state"' in phone.text and 'id="manual"' in phone.text
    assert "__TOKEN__" not in phone.text
    result = client.get("/phone-data").json()
    assert result["id"] == "shared-job" and result["voice"]["microphone_streaming"] is True
    hub.on_voice_status = None
    assert client.get("/phone-data").json()["voice"]["enabled"] is False


def test_a_screen_without_key_or_cookie_is_refused(tmp_path) -> None:
    for route in ("/hub", "/vault", "/dash"):
        _hub, _server, client = _http(tmp_path)  # fresh: no cookie yet
        assert client.get(route).status_code == 401


def test_one_keyed_visit_unlocks_every_screen_via_the_cookie(tmp_path) -> None:
    """The old pages link to each other with plain hrefs and poll their data
    with bare fetches; the session cookie is what lets those through."""
    _hub, server, client = _http(tmp_path)
    assert client.get("/dash", params={"key": server.token}).status_code == 200
    assert client.get("/vault").status_code == 200  # no key: the cookie carries it
    assert client.get("/graph-data").status_code == 200


def test_data_endpoints_refuse_the_uninvited(tmp_path) -> None:
    _hub, _server, client = _http(tmp_path)
    for route in ("/graph-data", "/selftalk-data", "/vault-data", "/api/last-answer"):
        assert client.get(route).status_code == 401, route


def test_the_graph_grows_from_the_wired_tool_roster(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    hub.tool_names = ("weather", "dice_roll")
    payload = client.get("/graph-data", params={"key": server.token}).json()
    ids = {node["id"] for node in payload["nodes"]}
    assert "muharraqi" in ids
    assert "tool:weather" in ids
    assert payload["stats"]["nodes"] == len(payload["nodes"])


def test_selftalk_reports_the_real_failure_ledger(tmp_path) -> None:
    import json

    state = tmp_path / "state"
    state.mkdir(parents=True)
    entry = {"ts": "2026-09-02T10:00:00", "what": "open the pod bay doors", "why": "no doors"}
    (state / "failures.jsonl").write_text(json.dumps(entry) + "\n", encoding="utf-8")
    _hub, server, client = _http(tmp_path)
    payload = client.get("/selftalk-data", params={"key": server.token}).json()
    errors = [m for m in payload["monologue"] if m["kind"] == "errors"]
    assert any("pod bay doors" in m["text"] for m in errors)


def test_the_fullscreen_answer_roundtrip(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    posted = client.post(
        "/api/push-answer",
        params={"key": server.token},
        json={"text": "the build is green", "kind": "diagnose"},
    )
    assert posted.json() == {"ok": True}
    fetched = client.get("/api/last-answer", params={"key": server.token}).json()
    assert fetched["text"] == "the build is green"
    assert fetched["kind"] == "diagnose"


def test_the_terminals_board_uses_the_wired_snapshot(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    hub.on_terminal_snapshot = lambda: {
        "cap": 50,
        "count": 1,
        "groups": {"primary": [{"name": "build", "running": 1}]},
    }
    payload = client.get("/terminals-data", params={"key": server.token}).json()
    assert payload["terminals"]["count"] == 1
    assert payload["watches"] == []


def test_a_board_button_reaches_the_wired_terminal_handler(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    seen: list[dict[str, Any]] = []

    def handle(params: dict[str, Any]) -> str:
        seen.append(params)
        return "Started 'build' in the background."

    hub.on_terminal = handle
    response = client.post(
        "/api/terminal",
        params={"key": server.token},
        json={"action": "run", "session": "build", "command": "pytest -q"},
    )
    assert response.json()["ok"] is True
    assert seen[0]["command"] == "pytest -q"


def test_an_unwired_terminal_board_says_so(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    response = client.post(
        "/api/terminal", params={"key": server.token}, json={"action": "run"}
    )
    assert response.status_code == 503


def test_the_radar_is_honest_about_not_existing(tmp_path) -> None:
    """The doctrine case: a screen with no subsystem behind it must say so,
    never render invented devices."""
    _hub, server, client = _http(tmp_path)
    payload = client.get("/radar-data", params={"key": server.token}).json()
    assert payload["ok"] is False
    assert "not built" in payload["error"]
    assert payload["devices"]["count"] == 0


def test_the_welcome_splash_points_at_this_server(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    response = client.get("/welcome", params={"key": server.token})
    assert response.status_code == 200
    assert "localhost:8000" not in response.text  # the old project's address


def test_the_network_page_carries_the_real_tree(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    response = client.get("/network", params={"key": server.token})
    assert "__JARVIS_LIVE_TREE__" in response.text
    assert "kernel/" in response.text  # a real Muharraqi directory, not the demo


def test_the_claude_report_button_is_honest_when_unwired(tmp_path) -> None:
    _hub, server, client = _http(tmp_path)
    response = client.post("/api/claude-report", params={"key": server.token})
    assert response.status_code == 503


def test_the_claude_report_button_starts_the_wired_job(tmp_path) -> None:
    hub, server, client = _http(tmp_path)
    hub.on_claude_report = lambda: "20260902-101010-diagnose"
    payload = client.post("/api/claude-report", params={"key": server.token}).json()
    assert payload == {"ok": True, "started": True, "job": "20260902-101010-diagnose"}


def test_the_terminals_snapshot_reflects_live_jobs(monkeypatch) -> None:
    from muharraqi.tools.multi_terminal import tool as terminal_board

    class StillRunning:
        stdout = None

        def poll(self) -> None:
            return None

    job = terminal_board._Job(name="build", command="pytest -q", process=StillRunning())  # type: ignore[arg-type]
    monkeypatch.setattr(terminal_board, "_jobs", {"build": job})

    board = terminal_board.snapshot()

    assert board["count"] == 1
    session = board["groups"]["primary"][0]
    assert session["name"] == "build"
    assert session["running"] == 1
    assert session["alive"] is True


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
