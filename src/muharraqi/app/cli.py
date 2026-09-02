"""Command-line entry point.

Three modes, each answering a different question:

    --check     Is this machine configured and ready?
    --offline   Does the conversation loop work, end to end, with no
                network, no API key, and no audio hardware?
    (default)   Run the assistant for real.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
import sys
import webbrowser

from muharraqi import __version__
from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.adapters.dashboard.server import DashboardServer
from muharraqi.adapters.hotkey import HotkeyListener, HotkeyUnavailable
from muharraqi.adapters.presenter.console import ConsolePresenter
from muharraqi.app.bootstrap import configure_logging
from muharraqi.app.container import (
    build_dashboard,
    build_engine,
    build_offline_engine,
    build_registry,
    connect_dashboard,
    with_dashboard,
)
from muharraqi.config.settings import Settings, load_settings
from muharraqi.core.errors import ConfigurationError, MuharraqiError
from muharraqi.core.ports import Presenter
from muharraqi.kernel.engine import ConversationEngine

__all__ = ["main"]

_log = logging.getLogger(__name__)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="muharraqi",
        description="A real-time, voice-first personal AI assistant.",
    )
    parser.add_argument("--version", action="version", version=f"muharraqi {__version__}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Report configuration and dependency status, then exit.",
    )
    mode.add_argument(
        "--offline",
        action="store_true",
        help="Run the conversation loop against a scripted backend "
        "(no network, no API key, no audio hardware).",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Also serve the browser dashboard, and print the access link.",
    )
    parser.add_argument(
        "--dashboard-host",
        default="127.0.0.1",
        help="Bind address for the dashboard. Use 0.0.0.0 to reach it from a phone.",
    )
    parser.add_argument("--dashboard-port", type=int, default=8765)
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open the dashboard in the browser automatically.",
    )
    parser.add_argument(
        "--max-sessions",
        type=int,
        default=None,
        help="Stop after this many connections. Default: run until interrupted.",
    )
    parser.add_argument("--log-level", default=None, help="DEBUG, INFO, WARNING, ERROR.")
    return parser.parse_args(argv)


def _run_check(settings: Settings) -> int:
    """Print an honest readiness report. Never guesses; states what it found."""
    from muharraqi.adapters.audio.devices import audio_backend_available
    from muharraqi.adapters.realtime.gemini_live import gemini_backend_available
    from muharraqi.app.container import assemble_instruction

    registry = build_registry()
    paths = settings.paths
    assert paths is not None

    # The self-audit: report what the prompt pipeline actually injects, so a
    # broken step is visible here instead of silently shrinking the persona.
    prompt = assemble_instruction(settings, registry)

    lines = [
        f"muharraqi {__version__}",
        f"  data directory   : {paths.root}",
        f"  settings file    : {paths.settings_file}"
        f"{'' if paths.settings_file.exists() else '  (absent, using defaults)'}",
        f"  log file         : {paths.log_file}",
        f"  model            : {settings.realtime.model}",
        f"  voice            : {settings.realtime.voice}",
        f"  tools registered : {len(registry)} ({', '.join(registry.names()) or 'none'})",
        f"  personality      : {prompt.summary()}",
        f"  instruction size : {len(prompt.text)} chars",
        f"  API key          : {'present' if settings.api_key else 'MISSING'}",
        f"  speech backend   : {'installed' if gemini_backend_available() else 'NOT installed'}",
        f"  audio backend    : {'installed' if audio_backend_available() else 'NOT installed'}",
    ]
    print("\n".join(lines))

    ready = bool(settings.api_key) and gemini_backend_available() and audio_backend_available()
    if ready:
        print("\nReady to run: muharraqi")
        return 0
    print(
        "\nNot ready for a live session. The offline self-test still works:\n"
        "    muharraqi --offline"
    )
    return 1


async def _run_engine(engine: ConversationEngine, max_sessions: int | None) -> None:
    """Run an engine, translating Ctrl-C into a clean shutdown."""
    loop = asyncio.get_running_loop()

    # SIGINT via the loop where supported, so an interrupt finishes the current
    # session instead of tearing the process down mid-sentence. Windows does not
    # implement this and falls back to the KeyboardInterrupt from asyncio.run.
    with contextlib.suppress(NotImplementedError, AttributeError):
        loop.add_signal_handler(signal.SIGINT, engine.request_stop)

    await engine.run(max_sessions=max_sessions)


def _run_offline(
    settings: Settings,
    max_sessions: int | None,
    args: argparse.Namespace | None = None,
) -> int:
    presenter: Presenter = ConsolePresenter()
    hub: DashboardHub | None = None
    server: DashboardServer | None = None

    if args is not None and args.dashboard:
        # Worth supporting: it lets the browser face be exercised end to end
        # without an API key, a microphone, or a single request to the service.
        hub, server = build_dashboard(host=args.dashboard_host, port=args.dashboard_port)
        presenter = with_dashboard(presenter, hub)

    # With the dashboard attached the scripted conversation replays for as
    # long as the page is open; without it, the two scenes run once and stop.
    engine, client, sink = build_offline_engine(
        settings, presenter=presenter, loop=hub is not None
    )
    sessions = max_sessions if max_sessions is not None else 2

    if hub is not None and server is not None:
        print("Running the offline self-test with the dashboard attached.")
        _announce_dashboard(server, args.dashboard_host)  # type: ignore[union-attr]
        print("The scripted conversation replays until you stop it. Ctrl-C to quit.\n")
        # Looping keeps the page alive to look at; a two-session run would be
        # over before a browser finished loading.
        asyncio.run(
            _run_with_dashboard(
                engine, hub, server, None, open_browser=not args.no_browser  # type: ignore[union-attr]
            )
        )
    else:
        print("Running the offline self-test (scripted backend, no hardware).\n")
        asyncio.run(_run_engine(engine, sessions))

    played = getattr(sink, "total_bytes", 0)
    tool_replies = [
        invocation
        for session in client.sessions
        for invocation in session.tool_results
    ]
    resumed = [config.resumption_handle for config in client.configs_seen]

    print("\n--- self-test summary ---")
    print(f"  sessions opened      : {client.connect_attempts}")
    print(f"  microphone chunks up : {sum(len(s.audio_sent) for s in client.sessions)}")
    print(f"  audio played (bytes) : {played}")
    print(f"  tool calls answered  : {len(tool_replies)}")
    for invocation in tool_replies:
        status = "FAILED" if invocation.result.failed else "ok"
        print(f"      {invocation.call.name} [{status}] {invocation.result.text[:70]}")
    print(f"  resumption handles   : {resumed}")

    healthy = (
        client.connect_attempts >= 2
        and played > 0
        and len(tool_replies) >= 1
        and not any(inv.result.failed for inv in tool_replies)
        and resumed[-1] is not None
    )
    print(f"\nRESULT: {'PASS' if healthy else 'FAIL'}")
    return 0 if healthy else 1


#: Injectable seam so tests never open a real browser.
_open_browser = webbrowser.open


def _open_dashboard(server: DashboardServer) -> None:
    """Open the dashboard in the default browser - so a restart (after Claude
    Code finished a job, say) comes back ready to use, not as a link to click.
    Best effort: a machine without a browser must not stop the assistant."""
    try:
        if _open_browser(server.url()):
            print("  Opened the dashboard in your browser.\n")
    except Exception as exc:  # noqa: BLE001 - a browser problem is not a voice problem
        print(f"  (could not open the browser automatically: {exc})\n")


def _announce_dashboard(server: DashboardServer, host: str) -> None:
    """Print the one link that grants access, and say why it is needed."""
    print("\n  Dashboard ready:")
    print(f"    {server.url()}")
    if host not in {"127.0.0.1", "localhost"}:
        print(f"    {server.lan_url()}   (from another device on this network)")
    print("  This link contains the access key. Anyone without it gets 401.")
    # Plain ASCII on purpose: a cp1252 Windows console cannot print the
    # menu glyph, and a crashed announcement would stop the whole server.
    print(
        "  More screens via the menu button on the page: /hub /live /answer "
        "/core /neural /mesh\n  /graph /network /mind /terminals /vault "
        "/radar - same browser, no key needed again.\n"
    )


async def _run_with_dashboard(
    engine: ConversationEngine,
    hub: DashboardHub,
    server: DashboardServer,
    max_sessions: int | None,
    *,
    open_browser: bool = False,
) -> None:
    """Run the engine and the web server together, each ending with the other."""
    connect_dashboard(hub, engine)
    hub.bind_loop(asyncio.get_running_loop())

    server_task = asyncio.create_task(server.serve(), name="dashboard")
    # Give the server a beat to bind. A dead port must stop the run with one
    # clear message now, not surface after the engine has already connected.
    await asyncio.sleep(0.3)
    if server_task.done() and server_task.exception() is not None:
        raise server_task.exception()  # type: ignore[misc]
    if open_browser:
        _open_dashboard(server)  # only once the port is really bound
    try:
        await _run_engine(engine, max_sessions)
    finally:
        server_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await server_task


def _run_live(settings: Settings, args: argparse.Namespace) -> int:
    """Start a real conversation, optionally with the browser face attached."""
    presenter: Presenter = ConsolePresenter()
    hub: DashboardHub | None = None
    server: DashboardServer | None = None

    if args.dashboard:
        hub, server = build_dashboard(host=args.dashboard_host, port=args.dashboard_port)
        presenter = with_dashboard(presenter, hub)

    engine = build_engine(settings, presenter=presenter)
    hotkey = _start_push_to_talk(settings, engine)

    try:
        if hub is not None and server is not None:
            _announce_dashboard(server, args.dashboard_host)
            print(_listening_line(settings))
            asyncio.run(
                _run_with_dashboard(
                    engine, hub, server, args.max_sessions, open_browser=not args.no_browser
                )
            )
        else:
            print(_listening_line(settings))
            asyncio.run(_run_engine(engine, args.max_sessions))
    finally:
        if hotkey is not None:
            hotkey.stop()
        # Sleep consolidation: distill this session's journal into an episode.
        # In a finally so Ctrl-C still consolidates before the process exits.
        _consolidate_session(settings)
    return 0


def _listening_line(settings: Settings) -> str:
    if settings.push_to_talk.enabled:
        return (
            f"Push-to-talk: hold {settings.push_to_talk.hotkey.upper()} to speak, let go "
            "to send. Microphone and connection stay closed otherwise. Ctrl-C to stop.\n"
        )
    return "Muharraqi is listening. Press Ctrl-C to stop.\n"


def _start_push_to_talk(settings: Settings, engine: ConversationEngine) -> HotkeyListener | None:
    """Install the global hotkey, or say plainly why push-to-talk has no key."""
    if not settings.push_to_talk.enabled:
        return None
    listener = HotkeyListener(
        settings.push_to_talk.hotkey, engine.press_to_talk, engine.release_to_talk
    )
    try:
        listener.start()
    except HotkeyUnavailable as exc:
        # The engine is already in push-to-talk mode: without the key there is
        # no way to open the microphone, so say exactly that - never fall back
        # to the always-open microphone the owner asked not to have.
        print(f"  Push-to-talk hotkey NOT active: {exc}")
        print("  Use the dashboard voice button, or install the extra and restart.\n")
        return None
    return listener


def _consolidate_session(settings: Settings) -> None:
    """Run memory consolidation, reporting honestly either way. Never raises."""
    try:
        from muharraqi.memory import consolidate

        paths = settings.paths
        result = consolidate.run(paths.root if paths else None)
        print(f"Memory: {result.reason}")
    except Exception as exc:  # noqa: BLE001 - a memory failure must not mar shutdown
        _log.exception("consolidation failed")
        print(f"Memory: consolidation failed: {exc}")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    try:
        settings = load_settings()
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    paths = settings.paths
    assert paths is not None
    paths.ensure()
    configure_logging(
        level=args.log_level or settings.log_level,
        log_file=paths.log_file,
    )

    if args.check:
        return _run_check(settings)

    try:
        if args.offline:
            return _run_offline(settings, args.max_sessions, args)

        return _run_live(settings, args)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0
    except MuharraqiError as exc:
        print(f"\n{exc}", file=sys.stderr)
        _log.debug("fatal", exc_info=True)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
