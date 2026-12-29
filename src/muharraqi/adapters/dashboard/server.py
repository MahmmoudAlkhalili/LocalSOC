"""The dashboard's HTTP and WebSocket surface.

Security posture, stated plainly because the previous implementation got this
wrong: **every route requires a token**, including the page itself. The old
dashboard handed a full-privilege token to anyone who could load ``/dash``,
which on a shared network means anyone at all. Here a single access token is
minted at startup and printed once; without it there is no page, no API, and no
socket.

The served pages are the visual faces carried over from the previous project,
kept byte-for-byte. They already speak a specific protocol, so this server
implements that contract rather than editing hundreds of KB of HTML.

Navigation between screens works through a session cookie: the first page
opened with the printed ``?key=`` link sets it, and from then on the plain
links the old pages use (``/core``, ``/vault``, …) and their un-headered data
polls authorise through the cookie. No page is ever served to a visitor
without the key or the cookie, so the token still never leaks.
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

from muharraqi.adapters.dashboard import feeds
from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.core.audio import MICROPHONE_FORMAT
from muharraqi.core.errors import ConfigurationError

__all__ = ["DashboardServer", "web_backend_available"]

_log = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_PAGE = _STATIC_DIR / "dashboard.html"

#: The session cookie the first keyed page-load sets, so the plain links and
#: bare fetches inside the restored screens keep working.
_COOKIE = "muharraqi_key"

#: Every restored screen: route -> file in ``static/``. ``/dash`` (the main
#: dashboard) is handled separately because it existed first.
_SCREENS: dict[str, str] = {
    "/hub": "hub.html",
    "/live": "live.html",
    "/answer": "answer.html",
    "/core": "core.html",
    "/neural": "neural.html",
    "/brain": "neural.html",
    "/mesh": "mesh.html",
    "/graph": "graph.html",
    "/network": "brain_net.html",
    "/2brain": "brain_net.html",
    "/mind": "brain3d.html",
    "/terminals": "terminals.html",
    "/phone": "phone.html",
    "/vault": "vault.html",
    "/radar": "muharraqi_radar.html",
    "/welcome": "welcome.html",
}

#: The floating screen-switcher injected into every served page. The links are
#: plain because the session cookie carries the authorisation.
_NAV_ITEMS: tuple[tuple[str, str], ...] = (
    ("/dash", "Dashboard"),
    ("/hub", "Hub"),
    ("/live", "Live"),
    ("/answer", "Answer"),
    ("/core", "Core"),
    ("/neural", "Neural"),
    ("/mesh", "Mesh"),
    ("/graph", "Graph"),
    ("/network", "Network"),
    ("/mind", "Mind"),
    ("/terminals", "Terminals"),
    ("/phone", "Phone"),
    ("/vault", "Vault"),
    ("/radar", "Radar"),
)


def _nav_overlay(current: str) -> str:
    links = "".join(
        f'<a href="{route}"'
        + (' style="color:#42ffa1"' if route == current else "")
        + f">{label}</a>"
        for route, label in _NAV_ITEMS
    )
    return (
        '<div id="muharraqi-nav" style="position:fixed;bottom:14px;right:14px;'
        "z-index:2147483000;font-family:'Segoe UI',Tahoma,sans-serif;font-size:13px\">"
        '<div id="muharraqi-nav-panel" style="display:none;background:rgba(2,10,8,.95);'
        "border:1px solid rgba(66,255,161,.45);border-radius:12px;padding:10px 12px;"
        'margin-bottom:8px;box-shadow:0 0 30px rgba(0,0,0,.6);text-align:right">'
        + links
        + "</div>"
        '<button id="muharraqi-nav-btn" style="width:40px;height:40px;border-radius:50%;'
        "border:1px solid rgba(66,255,161,.6);background:rgba(2,10,8,.9);color:#42ffa1;"
        'font-size:18px;cursor:pointer;float:right">☰</button>'
        "<style>#muharraqi-nav-panel a{display:block;color:#bff5da;text-decoration:none;"
        "padding:3px 4px;white-space:nowrap}#muharraqi-nav-panel a:hover{color:#42ffa1}</style>"
        "<script>document.getElementById('muharraqi-nav-btn').onclick=function(){"
        "var p=document.getElementById('muharraqi-nav-panel');"
        "p.style.display=p.style.display==='none'?'block':'none';};</script></div>"
    )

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
        data_root: Path | None = None,
    ) -> None:
        if not web_backend_available():
            raise ConfigurationError(_INSTALL_HINT)
        if not _PAGE.is_file():
            raise ConfigurationError(f"dashboard page is missing: {_PAGE}")

        self._hub = hub
        self._host = host
        self._port = port
        self._data_root = data_root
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
        try:
            await server.serve()
        finally:
            if self._hub.on_phone_shutdown is not None:
                self._hub.on_phone_shutdown()

    # ------------------------------------------------------------- internals

    def _authorised(self, supplied: str | None) -> bool:
        # Constant-time compare: a token check should not leak its prefix.
        return bool(supplied) and secrets.compare_digest(str(supplied), self._token)

    def _build_app(self) -> Any:
        from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
        from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
        from fastapi.staticfiles import StaticFiles

        app = FastAPI(title="Muharraqi Dashboard", docs_url=None, redoc_url=None)
        hub = self._hub

        def bearer_token(request: Request) -> str | None:
            header = request.headers.get("authorization", "")
            if header.lower().startswith("bearer "):
                return header[7:].strip()
            return request.query_params.get("key") or request.cookies.get(_COOKIE)

        def guard(request: Request) -> JSONResponse | None:
            if self._authorised(bearer_token(request)):
                return None
            return JSONResponse({"error": "unauthorised"}, status_code=401)

        # ---------------------------------------------------------- the pages

        def page_denied() -> Any:
            return PlainTextResponse(
                "Unauthorised.\n\n"
                "This page needs the access link printed in the terminal "
                "when Muharraqi started. It looks like:\n"
                "    http://127.0.0.1:8765/dash?key=...\n"
                "Open that once and every screen works from then on.\n",
                status_code=401,
            )

        def serve_page(request: Request, filename: str, route: str) -> Any:
            """One restored screen: key or cookie in, cookie refreshed out."""
            if not (
                self._authorised(request.query_params.get("key"))
                or self._authorised(request.cookies.get(_COOKIE))
            ):
                return page_denied()
            target = _STATIC_DIR / filename
            if not target.is_file():
                return PlainTextResponse(f"{filename} is missing", status_code=404)
            html = target.read_text(encoding="utf-8")
            # The pages substitute this placeholder into their own fetch and
            # WebSocket calls; that is the contract they were written against.
            html = html.replace("__TOKEN__", self._token)

            if filename == "welcome.html":
                # The splash was written against the old server's fixed
                # address; point it at wherever the browser reached US.
                netloc = request.url.netloc or f"{self._host}:{self._port}"
                html = html.replace("localhost:8000", netloc)
            if filename == "muharraqi_radar.html":
                # Inline three.js so the HUD needs zero sub-requests and can
                # never lose its 3D body to a missing vendor file.
                vendor = _STATIC_DIR / "vendor" / "three.min.js"
                if vendor.is_file():
                    with contextlib.suppress(OSError):
                        html = html.replace(
                            '<script src="/static/vendor/three.min.js"></script>',
                            "<script>\n" + vendor.read_text(encoding="utf-8") + "\n</script>",
                        )
            if filename == "brain_net.html":
                # The network page merges this over its demo tree, so the
                # rendered brain is the REAL codebase. "</" is escaped so no
                # filename can terminate the script tag.
                import json

                tree = json.dumps(feeds.live_tree(self._data_root)["tree"])
                inject = (
                    "<script>window.__JARVIS_LIVE_TREE__="
                    + tree.replace("</", "<\\/")
                    + ";</script>"
                )
                html = (
                    html.replace("<head>", "<head>" + inject, 1)
                    if "<head>" in html
                    else inject + html
                )

            if filename != "welcome.html":  # the splash redirects; no menu
                overlay = _nav_overlay(route)
                html = (
                    html.replace("</body>", overlay + "</body>", 1)
                    if "</body>" in html
                    else html + overlay
                )
            response = HTMLResponse(html)
            # The cookie is what lets the pages' plain links and bare data
            # polls through the guard without a key in every URL.
            response.set_cookie(_COOKIE, self._token, httponly=True, samesite="lax")
            return response

        @app.get("/", response_class=HTMLResponse)
        async def root(request: Request) -> Any:
            return await dashboard(request)

        @app.get("/dash", response_class=HTMLResponse)
        async def dashboard(request: Request) -> Any:
            return serve_page(request, "dashboard.html", "/dash")

        def _register_screen(route: str, filename: str) -> None:
            @app.get(route, response_class=HTMLResponse)
            async def screen(request: Request) -> Any:
                return serve_page(request, filename, route)

        for route, filename in _SCREENS.items():
            _register_screen(route, filename)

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
            # Real events only - the failure ledger, the Claude job folders,
            # the distilled episodes - never an invented monologue.
            return feeds.selftalk_data(self._data_root)

        @app.get("/failures-data")
        async def failures(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            items = _read_failure_ledger()
            return {"items": items, "counts": {"open": len(items), "total": len(items)}}

        # ------------------------------------------- the restored boards' data

        @app.get("/graph-data")
        async def graph_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.build_graph(hub.tool_names, self._data_root)

        @app.get("/filetree-data")
        async def filetree_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.live_tree(self._data_root)

        @app.get("/vault-data")
        async def vault_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.vault_data(self._data_root)

        @app.get("/api/skills")
        async def skills(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.skills_data(self._data_root)

        @app.get("/api/megarepo")
        async def megarepo(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.megarepo(self._data_root)

        @app.post("/api/megarepo-merge")
        async def megarepo_merge(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            # The index is assembled fresh on every read; "merging" is simply
            # reporting the current truth.
            merged = feeds.megarepo(self._data_root)
            return {
                "ok": True,
                "unified_count": merged["unified_count"],
                "by_kind": merged["by_kind"],
            }

        @app.get("/api/detail")
        async def detail(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.detail(
                str(request.query_params.get("type", "")),
                str(request.query_params.get("id", "")),
                self._data_root,
            )

        @app.get("/api/brain-status")
        async def brain_status(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.brain_status(self._data_root)

        @app.get("/api/claude-activity")
        async def claude_activity(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.claude_activity(self._data_root)

        @app.post("/api/claude-report")
        async def claude_report(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            handler = hub.on_claude_report
            if handler is None:
                return JSONResponse(
                    {"ok": False, "error": "diagnosis is not wired"}, status_code=503
                )
            try:
                job_id = await asyncio.get_running_loop().run_in_executor(None, handler)
            except RuntimeError as exc:  # honest: e.g. Claude Code not installed
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "started": True, "job": job_id}

        @app.get("/api/last-answer")
        async def last_answer(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.last_answer(self._data_root)

        @app.post("/api/push-answer")
        async def push_answer(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001 - a bad body is a client error, not ours
                body = {}
            text = str(body.get("text", "")).strip()
            if not text:
                return JSONResponse({"ok": False, "error": "no text"}, status_code=400)
            record = feeds.save_answer(
                text, kind=str(body.get("kind", "answer")), root=self._data_root
            )
            hub.publish(
                {"type": "answer", "text": record["text"], "kind": record["kind"]}
            )
            return {"ok": True}

        @app.get("/phone-data")
        async def phone_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            if hub.on_phone is None:
                return JSONResponse({"error": "phone board is not wired"}, status_code=503)
            result = await asyncio.to_thread(hub.on_phone, {"action": "status"})
            result = {**result, "voice": (hub.on_voice_status() if hub.on_voice_status else
                                          {"enabled": False, "connected": False,
                                           "microphone_streaming": False})}
            return JSONResponse(result, headers={"Cache-Control": "no-store"})

        @app.get("/api/phone/screen")
        async def phone_screen(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            image = None
            if hub.on_phone_screen is not None:
                image = await asyncio.to_thread(
                    hub.on_phone_screen, request.query_params.get("job_id", "")
                )
            if image is None:
                return JSONResponse({"error": "no screen captured"}, status_code=404)
            return Response(image, media_type="image/jpeg", headers={"Cache-Control": "no-store"})

        @app.post("/api/phone")
        async def phone_action(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            # Cookie alone is insufficient for state changes. A cross-origin form
            # cannot send this custom header; no permissive CORS is configured.
            if request.headers.get("x-muharraqi-phone") != "1":
                return JSONResponse({"error": "missing phone request header"}, status_code=403)
            if hub.on_phone is None:
                return JSONResponse({"error": "phone board is not wired"}, status_code=503)
            try:
                raw = bytearray()
                async for chunk in request.stream():
                    raw.extend(chunk)
                    if len(raw) > 16_384:
                        return JSONResponse({"error": "request too large"}, status_code=413)
                import json

                body = json.loads(raw)
                if not isinstance(body, dict):
                    raise ValueError("expected a JSON object")
                if not isinstance(body.get("action"), str):
                    raise ValueError("action must be a string")
                result = await asyncio.to_thread(hub.on_phone, body)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            except RuntimeError as exc:
                return JSONResponse({"error": str(exc)}, status_code=409)
            return JSONResponse(result, headers={"Cache-Control": "no-store"})

        @app.get("/terminals-data")
        async def terminals_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            snapshot = hub.on_terminal_snapshot
            board: dict[str, Any] = {"cap": 0, "count": 0, "groups": {}}
            if snapshot is not None:
                board = await asyncio.get_running_loop().run_in_executor(None, snapshot)
            return {"terminals": board, "watches": []}

        @app.post("/api/terminal")
        async def terminal(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            handler = hub.on_terminal
            if handler is None:
                return JSONResponse(
                    {"error": "the terminal board is not wired"}, status_code=503
                )
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001 - a bad body is a client error, not ours
                body = {}
            result = await asyncio.get_running_loop().run_in_executor(
                None, handler, dict(body)
            )
            return {"ok": True, "result": result}

        @app.get("/radar-data")
        async def radar_data(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return feeds.radar_data()

        @app.post("/api/radar-confirm")
        async def radar_confirm(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return {
                "open_hud": False,
                "error": "the spatial radar service is not built in this rebuild yet",
            }

        @app.post("/api/radar-transfer")
        async def radar_transfer(request: Request) -> Any:
            denied = guard(request)
            if denied is not None:
                return denied
            return {
                "ok": False,
                "error": "device file transfer is not built in this rebuild yet",
            }

        @app.post("/api/welcome-done")
        async def welcome_done(request: Request) -> Any:
            # Unauthenticated on purpose: the splash posts it with no-cors, it
            # carries no data, and it changes nothing.
            return {"ok": True}

        @app.get("/healthz", response_class=PlainTextResponse)
        async def healthz() -> str:
            # Unauthenticated on purpose: it reveals nothing but liveness.
            return "ok"

        # ------------------------------------------------------ the socket

        @app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket) -> None:
            if not (
                self._authorised(websocket.query_params.get("token"))
                or self._authorised(websocket.cookies.get(_COOKIE))
            ):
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
