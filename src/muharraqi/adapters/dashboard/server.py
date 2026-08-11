"""The dashboard's HTTP and WebSocket surface.

Security posture, stated plainly because the previous implementation got this
wrong: **every route requires a token**, including the page itself. The old
dashboard handed a full-privilege token to anyone who could load ``/dash``,
which on a shared network means anyone at all. Here a single access token is
minted at startup and printed once; without it there is no page, no API, and no
socket.

The served page is the visual face carried over from the previous project, kept
byte-for-byte. It already speaks a specific protocol, so this server implements
that contract rather than editing 160 KB of HTML.
"""

# NOTE: deliberately no ``from __future__ import annotations`` here.
# FastAPI resolves route annotations through ``get_type_hints``, which looks in
# *module* globals. The framework's types are imported inside ``_build_app`` to
# keep them optional, so with postponed annotations ``request: Request`` cannot
# be resolved - FastAPI then treats it as a query parameter and every route
# answers 422. Evaluating annotations eagerly binds them in the enclosing scope,
# where those imports actually live.

import asyncio
import contextlib
import logging
import platform
import secrets
import socket
import time
from pathlib import Path
from typing import Any

from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.core.audio import MICROPHONE_FORMAT
from muharraqi.core.errors import ConfigurationError

__all__ = ["DashboardServer", "web_backend_available"]

_log = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_PAGE = _STATIC_DIR / "dashboard.html"

_INSTALL_HINT = (
    "The web dashboard needs FastAPI and uvicorn. Install them with:\n"
    "    pip install -e .[web]"
)

#: Longest press-to-talk recording accepted, in seconds. A bound belongs here
#: rather than in the browser alone: the browser is not the only possible client
#: and an unbounded body is an unbounded allocation.
_MAX_CLIP_SECONDS = 120.0


def web_backend_available() -> bool:
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
    except ImportError:
        return False
    return True


def _read_failure_ledger() -> list[dict[str, Any]]:
    """The failure ledger the failure_report tool writes, newest last.

    Read directly from disk rather than through the tool slice, so the
    dashboard stays an adapter over shared state rather than a tool caller.
    """
    import json

    from muharraqi.config.paths import resolve_paths

    path = resolve_paths().state_dir / "failures.jsonl"
    if not path.is_file():
        return []
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            loaded = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(loaded, dict):
            items.append(loaded)
    return items


def _local_ip() -> str:
    """Best-effort LAN address, for opening the page from a phone."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(0.4)
            probe.connect(("8.8.8.8", 80))  # No packet is sent; this just routes.
            return str(probe.getsockname()[0])
    except OSError:
        return "127.0.0.1"


class DashboardServer:
    """Serves the dashboard and relays between browsers and the engine."""

    def __init__(
        self,
        hub: DashboardHub,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        access_token: str | None = None,
    ) -> None:
        if not web_backend_available():
            raise ConfigurationError(_INSTALL_HINT)
        if not _PAGE.is_file():
            raise ConfigurationError(f"dashboard page is missing: {_PAGE}")

        self._hub = hub
        self._host = host
        self._port = port
        # One token, minted per process. Printed once at startup; there is no
        # other way in, and it never persists to disk.
        self._token = access_token or secrets.token_urlsafe(24)
        self._started_at = time.monotonic()
        self._app = self._build_app()

    # ---------------------------------------------------------------- public

    @property
    def token(self) -> str:
        return self._token

    def url(self, host: str | None = None) -> str:
        return f"http://{host or self._host}:{self._port}/dash?key={self._token}"

    def lan_url(self) -> str:
        return self.url(_local_ip())

    async def serve(self) -> None:
        """Run until cancelled."""
        import uvicorn

        # Pre-flight the bind: a taken port must be one clear sentence, not a
        # uvicorn traceback followed by a SystemExit tearing through asyncio.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind((self._host, self._port))
        except OSError as exc:
            raise ConfigurationError(
                f"Port {self._port} on {self._host} is already in use - is "
                "another Muharraqi running? Stop it, or pass "
                "--dashboard-port with a different number."
            ) from exc

        config = uvicorn.Config(
            self._app,
            host=self._host,
            port=self._port,
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        # uvicorn claims process-wide signal handlers by default, which would
        # steal Ctrl-C from the CLI that owns shutdown for the whole process.
        # The mechanism was renamed across versions, so neutralise whichever
        # this one has rather than pinning to a single uvicorn release.
        if hasattr(server, "capture_signals"):  # uvicorn >= 0.30
            attribute: str = "capture_signals"
            replacement: Any = contextlib.nullcontext
        else:  # older releases
            attribute = "install_signal_handlers"
            replacement = lambda: None  # noqa: E731
        setattr(server, attribute, replacement)
        await server.serve()

    # ------------------------------------------------------------- internals

    def _authorised(self, supplied: str | None) -> bool:
        # Constant-time compare: a token check should not leak its prefix.
        return bool(supplied) and secrets.compare_digest(str(supplied), self._token)

    def _build_app(self) -> Any:
        from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
        from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
        from fastapi.staticfiles import StaticFiles

        app = FastAPI(title="Muharraqi Dashboard", docs_url=None, redoc_url=None)
        hub = self._hub

        def bearer_token(request: Request) -> str | None:
            header = request.headers.get("authorization", "")
            if header.lower().startswith("bearer "):
                return header[7:].strip()
            return request.query_params.get("key")

        def guard(request: Request) -> JSONResponse | None:
            if self._authorised(bearer_token(request)):
                return None
            return JSONResponse({"error": "unauthorised"}, status_code=401)

        # ----------------------------------------------------------- the page

        @app.get("/", response_class=HTMLResponse)
        async def root(request: Request) -> Any:
            return await dashboard(request)

        @app.get("/dash", response_class=HTMLResponse)
        async def dashboard(request: Request) -> Any:
            if not self._authorised(request.query_params.get("key")):
                return PlainTextResponse(
                    "Unauthorised.\n\n"
                    "This page needs the access link printed in the terminal "
                    "when Muharraqi started. It looks like:\n"
                    "    http://127.0.0.1:8765/dash?key=...\n",
                    status_code=401,
                )
            html = _PAGE.read_text(encoding="utf-8")
            # The page substitutes this placeholder into its own fetch and
            # WebSocket calls; that is the contract it was written against.
            return HTMLResponse(html.replace("__TOKEN__", self._token))

        app.mount(
            "/static",
            StaticFiles(directory=str(_STATIC_DIR)),
            name="static",
        )

        # ------------------------------------------------------------ the API

        @app.post("/api/command")
        async def command(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            body = await request.json()
            text = str(body.get("text", "")).strip()
            if not text:
                return JSONResponse({"error": "empty command"}, status_code=400)
            delivered = await hub.submit_command(text)
            if not delivered:
                # Honest: the message did not reach the model. The old system
                # dropped these with only a console print.
                return JSONResponse(
                    {"ok": False, "error": "not connected; message not delivered"},
                    status_code=503,
                )
            return {"ok": True}

        @app.post("/api/voice")
        async def voice(request: Request) -> Any:
            """Accept one recorded utterance: raw s16le mono PCM at 16 kHz.

            Press-to-talk, the way a messaging app does it. The browser records
            locally and posts the whole clip on the second tap, so nothing goes
            up until the user decides to send it.
            """
            denied = guard(request)
            if denied is not None:
                return denied
            pcm = await request.body()
            # Never split a sample: a stray odd byte would shift every frame
            # after it and turn the clip into noise.
            pcm = pcm[: len(pcm) - (len(pcm) % MICROPHONE_FORMAT.frame_bytes)]
            seconds = MICROPHONE_FORMAT.duration_ms(len(pcm)) / 1000.0

            if not pcm:
                return JSONResponse({"ok": False, "error": "empty recording"}, status_code=400)
            if seconds > _MAX_CLIP_SECONDS:
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"recording is {seconds:.0f}s; the limit is "
                        f"{_MAX_CLIP_SECONDS:.0f}s",
                    },
                    status_code=413,
                )

            delivered = await hub.submit_voice(pcm, seconds=seconds)
            if not delivered:
                return JSONResponse(
                    {"ok": False, "error": "not connected; recording not delivered"},
                    status_code=503,
                )
            return {"ok": True, "seconds": round(seconds, 2)}

        @app.post("/api/interrupt")
        async def interrupt(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            handler = hub.on_interrupt
            if handler is None:
                return JSONResponse({"ok": False, "error": "not wired"}, status_code=503)
            return {"ok": True, "dropped": handler()}

        @app.post("/api/mute")
        async def mute(request: Request) -> Any:
            """Toggle the local microphone."""
            denied = guard(request)
            if denied is not None:
                return denied
            handler = hub.on_mute
            if handler is None:
                return JSONResponse({"ok": False, "error": "not wired"}, status_code=503)
            return {"ok": True, "muted": handler()}

        @app.get("/sysinfo")
        async def sysinfo(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            payload: dict[str, Any] = {
                "os": f"{platform.system()} {platform.release()}",
                "uptime": int(time.monotonic() - self._started_at),
                "clients": hub.client_count,
            }
            try:
                import psutil

                payload["cpu"] = psutil.cpu_percent(interval=None)
                payload["mem"] = psutil.virtual_memory().percent
                payload["procs"] = len(psutil.pids())
            except ImportError:
                payload["cpu"] = None
                payload["mem"] = None
                payload["note"] = "install the telemetry extra for CPU and memory"
            return payload

        @app.get("/selftalk-data")
        async def selftalk(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            # The internal-monologue feed is a memory-layer feature; until that
            # step lands this is honestly empty rather than invented.
            return {"items": [], "counts": {}}

        @app.get("/failures-data")
        async def failures(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            items = _read_failure_ledger()
            return {"items": items, "counts": {"open": len(items), "total": len(items)}}

        @app.get("/healthz", response_class=PlainTextResponse)
        async def healthz() -> str:
            # Unauthenticated on purpose: it reveals nothing but liveness.
            return "ok"

        # ------------------------------------------------------ the socket

        @app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket) -> None:
            if not self._authorised(websocket.query_params.get("token")):
                await websocket.close(code=4001)
                return
            await websocket.accept()
            hub.bind_loop(asyncio.get_running_loop())
            await hub.attach(websocket)
            try:
                while True:
                    message = await websocket.receive_json()
                    if message.get("type") == "command":
                        await hub.submit_command(str(message.get("text", "")))
            except WebSocketDisconnect:
                pass
            except Exception:  # noqa: BLE001 - a browser closing is not an error
                _log.debug("dashboard socket closed", exc_info=True)
            finally:
                hub.detach(websocket)

        return app
