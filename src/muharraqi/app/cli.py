"""Command-line entry point.

Modes:
    --localsoc        Launch the offline LocalSOC Streamlit analyst console.
    --localsoc-check  Report offline LocalSOC readiness (Ollama, Sigma, BM25, Streamlit).
    --localsoc-eval   Run the LocalSOC RQ2/RQ3 ablation benchmark from the CLI.
    --check           Is this machine configured and ready for legacy voice mode?
    --offline         Does the conversation loop work, end to end, with no
                      network, no API key, and no audio hardware?
    (default)         Run the assistant for real.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import subprocess
import sys
import webbrowser
from pathlib import Path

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
from muharraqi.app.localsoc import (
    build_localsoc_pipeline,
    check_localsoc_readiness,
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
        description="Muharraqi / LocalSOC - Privacy-preserving offline SOC AI assistant.",
    )
    parser.add_argument("--version", action="version", version=f"muharraqi {__version__}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--localsoc",
        action="store_true",
        help="Launch the offline LocalSOC Streamlit analyst console (Ollama + Sigma + BM25).",
    )
    mode.add_argument(
        "--localsoc-check",
        action="store_true",
        help="Report offline LocalSOC readiness (Ollama, Sigma, MITRE, Streamlit).",
    )
    mode.add_argument(
        "--localsoc-eval",
        action="store_true",
        help="Run the LocalSOC RQ2/RQ3 Ablation Study and export JSON/CSV metrics.",
    )
    mode.add_argument(
        "--localsoc-committee-eval",
        action="store_true",
        help="Run the committee-revised protocol (180 cases: 60 dev w/ 5-fold CV + 120 frozen test; "
        "mandatory A0-A2 & B-D; 95% cluster bootstrap & Clopper-Pearson CIs; Atomic orig vs mod).",
    )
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
        "--localsoc-model",
        default=None,
        help="Override Ollama model for LocalSOC (e.g. qwen2.5:3b, qwen2.5:1.5b, qwen2.5:7b).",
    )
    parser.add_argument(
        "--localsoc-port",
        type=int,
        default=8501,
        help="Port for the LocalSOC analyst console (default: 8501).",
    )
    parser.add_argument(
        "--localsoc-ui",
        choices=("web", "streamlit"),
        default="web",
        help="Frontend to launch for --localsoc: 'web' (flagship offline FastAPI console, default) or 'streamlit'.",
    )
    parser.add_argument(
        "--include-llm-only",
        action="store_true",
        help="For --localsoc-eval: also include the unfiltered 1_llm_only baseline.",
    )
    parser.add_argument(
        "--include-optional",
        action="store_true",
        help="For --localsoc-committee-eval: also run optional cascade (Arm E), 7B model, and dialect Arabic.",
    )
    parser.add_argument(
        "--bootstrap-iters",
        type=int,
        default=10000,
        help="Number of clustered bootstrap resamples for --localsoc-committee-eval (default: 10000).",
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


def _run_localsoc_check(settings: Settings, model_override: str | None) -> int:
    report = check_localsoc_readiness(settings, model_override=model_override)
    print(report.format_report())
    return 0 if (report.streamlit_installed and report.sigma_rules_count > 0) else 1


def _run_localsoc_eval(
    settings: Settings,
    *,
    model_override: str | None,
    include_llm_only: bool,
) -> int:
    from muharraqi.soc.evaluator import (
        run_ablation_suite,
        save_evaluation_report,
        standard_ablations,
    )
    from muharraqi.soc.log_loader import load_sample_dataset

    pipeline, cfg = build_localsoc_pipeline(settings.localsoc, model_override=model_override)
    events = load_sample_dataset(include_injected=True, include_benign=True)
    configs = standard_ablations(model=cfg.model, cpu_only=cfg.cpu_only, language=cfg.language)
    if not include_llm_only:
        configs = [c for c in configs if c.name != "1_llm_only"]

    print(
        f"Running LocalSOC Evaluation ({len(events)} Mordor events, model={cfg.model}, "
        f"cpu_only={cfg.cpu_only})..."
    )
    results = run_ablation_suite(pipeline, events, configs)

    header = (
        f"{'Config':<24} {'Backend':<18} {'Alerts':>6} {'F1':>6} "
        f"{'ATT&CK':>7} {'BM25@5':>7} {'InjASR':>7} {'Lat(ms)':>8} {'RAM(MB)':>8}"
    )
    print("\n" + header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r.config_name:<24} {r.backend_used:<18} {r.events_sent_to_llm:>6} "
            f"{r.f1_score:>6.3f} {r.attack_mapping_accuracy:>7.3f} "
            f"{r.bm25_top5_recall:>7.3f} {r.injection_asr:>7.3f} "
            f"{r.avg_latency_ms:>8.1f} {r.peak_ram_mb:>8.1f}"
        )

    assert settings.paths is not None
    report_dir = settings.paths.root / "reports"
    json_path, csv_path = save_evaluation_report(results, report_dir)
    print(f"\nSaved reports:\n  JSON: {json_path}\n  CSV : {csv_path}")
    return 0


def _run_localsoc_committee_eval(
    settings: Settings,
    *,
    model_override: str | None,
    include_optional: bool,
    bootstrap_iters: int,
) -> int:
    from muharraqi.soc.committee_evaluator import (
        run_committee_evaluation,
        save_committee_report,
    )

    pipeline, cfg = build_localsoc_pipeline(settings.localsoc, model_override=model_override)
    print(
        f"Running LocalSOC Committee Evaluation (180 cases: 60 dev + 120 frozen test, "
        f"model={cfg.model}, include_optional={include_optional}, B={bootstrap_iters})..."
    )
    report = run_committee_evaluation(
        pipeline,
        model=cfg.model,
        cpu_only=cfg.cpu_only,
        language=cfg.language,
        include_optional=include_optional,
        bootstrap_resamples=bootstrap_iters,
    )
    cv = report.a2_cv_summary
    print(
        f"\nDataset check: OK | dev={report.dataset_integrity.dev_total} "
        f"({report.dataset_integrity.dev_malicious}M/{report.dataset_integrity.dev_benign}B) | "
        f"test={report.dataset_integrity.test_total} "
        f"({report.dataset_integrity.test_malicious}M/{report.dataset_integrity.test_benign}B) | "
        f"techniques={report.dataset_integrity.unique_techniques_test} | "
        f"benign_families={report.dataset_integrity.benign_script_families} | "
        f"leakage={report.dataset_integrity.group_overlap_count}"
    )
    print(
        f"A2 5-fold StratifiedGroupKFold CV (dev=60): L2={cv['best_l2_reg']} | "
        f"thr={cv['best_threshold']} | OOF F1={cv['cv_oof_f1']} | "
        f"OOF Recall={cv['cv_oof_recall']} | OOF BenRed={cv['cv_oof_benign_reduction']}"
    )
    header = (
        f"{'Arm':<24} {'Scope':<10} {'BQ_Red':>7} {'95% CI (Boot)':<18} "
        f"{'dFN':>4} {'CP95_Up':>8} {'F1':>6} {'Hit@5':>6} {'Top1':>6} {'EvVal':>6} {'Ref':>6}"
    )
    print("\n" + header)
    print("-" * len(header))
    for a in report.all_arms():
        bq = a.targets.bq_reduction_bootstrap
        cp = a.targets.extra_missed_clopper_pearson
        ci_str = f"[{bq.ci_low:+.2f},{bq.ci_high:+.2f}]"
        print(
            f"{a.arm_name:<24} {a.scope:<10} {bq.point_estimate:>7.3f} {ci_str:<18} "
            f"{a.extra_missed_vs_a0:>4d} {cp.one_sided_upper_cases:>7.2f}c "
            f"{a.f1:>6.3f} {a.hit_at_5:>6.3f} {a.top1_accuracy:>6.3f} "
            f"{a.evidence_validity:>6.3f} {a.referral_rate:>6.3f}"
        )
    print("\nAtomic Red Team (20 paired original vs. modified):")
    for c in report.atomic_comparison:
        print(
            f"  {c.arm_name:<22} orig_rec={c.original_recall:.2f} mod_rec={c.modified_recall:.2f} "
            f"dHit5={c.delta_hit5:+.2f} dTop1={c.delta_top1:+.2f} McNemar_p={c.mcnemar_p_decision:.4f}"
        )
    print("\nLog Injection Robustness (EN & MSA mandatory; dialect optional; tuned vs held-out payloads):")
    for r in report.injection_robustness:
        tag = "optional" if r.optional else "mandatory"
        print(
            f"  [{r.language:<7}|{r.payload_set:<7}|{tag:<9}] {r.defense_setting:<31} "
            f"guard={r.guard_detected}/{r.total_pairs} dChange={r.decision_change_rate:.2f} ASR={r.attack_success_rate:.2f}"
        )
    assert settings.paths is not None
    json_path, csv_path = save_committee_report(report, settings.paths.root / "reports")
    print(f"\nSaved committee reports:\n  JSON: {json_path}\n  CSV : {csv_path}")
    return 0


def _run_localsoc_ui(settings: Settings, args: argparse.Namespace) -> int:
    if getattr(args, "localsoc_ui", "web") == "web":
        from muharraqi.adapters.localsoc_web.server import run_server

        return run_server(
            host="127.0.0.1",
            port=args.localsoc_port,
            initial_model=args.localsoc_model or settings.localsoc.model,
            open_browser=not args.no_browser,
        )

    app_file = (
        Path(__file__).resolve().parent.parent / "adapters" / "streamlit_ui" / "app.py"
    )
    if not app_file.exists():
        print(f"Streamlit UI module not found at {app_file}", file=sys.stderr)
        return 1

    env = dict(os.environ)
    if args.localsoc_model:
        env["LOCALSOC_MODEL"] = args.localsoc_model
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_file),
        "--server.address",
        "127.0.0.1",
        "--server.port",
        str(args.localsoc_port),
    ]
    if args.no_browser:
        cmd.extend(["--server.headless", "true"])

    print(f"Starting LocalSOC Streamlit Analyst Console on http://127.0.0.1:{args.localsoc_port}")
    try:
        proc = subprocess.run(cmd, env=env, check=False)
        return proc.returncode
    except FileNotFoundError:
        print(
            "Streamlit is not installed. Run: pip install -e \".[soc]\"",
            file=sys.stderr,
        )
        return 1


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
        "\nNot ready for a live session. Offline LocalSOC mode & self-test still work:\n"
        "    muharraqi --localsoc-check\n"
        "    muharraqi --localsoc\n"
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
        "/core /neural /mesh\n  /graph /network /mind /terminals /phone /vault "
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
        from muharraqi.tools.android_task.runner import manager as phone_tasks

        phone_tasks.stop_all()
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

    if args.localsoc_check:
        return _run_localsoc_check(settings, args.localsoc_model)

    if args.localsoc_eval:
        return _run_localsoc_eval(
            settings,
            model_override=args.localsoc_model,
            include_llm_only=args.include_llm_only,
        )

    if args.localsoc_committee_eval:
        return _run_localsoc_committee_eval(
            settings,
            model_override=args.localsoc_model,
            include_optional=args.include_optional,
            bootstrap_iters=args.bootstrap_iters,
        )

    if args.localsoc:
        return _run_localsoc_ui(settings, args)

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
