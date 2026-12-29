"""Voice-first phone assistant; a silent diagnostic board is explicitly opt-in."""

from __future__ import annotations

import argparse
import asyncio
import contextlib

from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.adapters.dashboard.server import DashboardServer
from muharraqi.app.container import connect_phone_board


async def serve(port: int) -> None:
    hub = DashboardHub()
    hub.bind_loop(asyncio.get_running_loop())
    connect_phone_board(hub)
    server = DashboardServer(hub, port=port)
    print(server.url().replace("/dash?", "/phone?"), flush=True)
    try:
        await server.serve()
    finally:
        if hub.on_phone_shutdown:
            hub.on_phone_shutdown()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Muharraqi voice-first phone assistant")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--dashboard-only",
        action="store_true",
        help="Diagnostic board only: do not open the microphone or speech session.",
    )
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if not args.dashboard_only:
        from muharraqi.app.cli import main as assistant_main

        forwarded = ["--dashboard", "--dashboard-port", str(args.port)]
        if args.no_browser:
            forwarded.append("--no-browser")
        return assistant_main(forwarded)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve(args.port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
