"""FastAPI backend for the flagship offline LocalSOC Command Console.

100% offline, zero external CDNs, zero cloud APIs. Reuses the real
``muharraqi.soc`` engines and ``muharraqi.app.localsoc`` composition root.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import webbrowser
from dataclasses import asdict, is_dataclass, replace
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from muharraqi.adapters.realtime.ollama_local import ollama_server_status
from muharraqi.app.localsoc import (
    LocalSOCAssistant,
    build_localsoc_assistant,
    check_localsoc_readiness,
)
from muharraqi.config.settings import load_settings
from muharraqi.soc.attack_graph import (
    build_attack_graph,
    build_mitre_heatmap,
    export_attack_navigator_layer,
    extract_iocs,
    render_attack_graph_svg,
)
from muharraqi.soc.case_store import CASE_STATUSES
from muharraqi.soc.committee_evaluator import (
    committee_report_to_csv,
    run_committee_evaluation,
)
from muharraqi.soc.committee_verify import decision_from_verdict, verify_triage_output
from muharraqi.soc.evaluator import (
    ablation_results_to_csv,
    run_ablation_suite,
    standard_ablations,
)
from muharraqi.soc.live_windows import collect_live_windows_events
from muharraqi.soc.log_loader import (
    load_events_from_text,
    load_linux_server_dataset,
    load_sample_dataset,
    load_windows_server_dataset,
)
from muharraqi.soc.models import SigmaAlert, TriageResult, WindowsLogEvent
from muharraqi.soc.redteam_arena import list_arena_challenges, run_arena_suite
from muharraqi.soc.report_exporter import (
    export_incident_report_html,
    export_incident_report_markdown,
)
from muharraqi.soc.rule_suggester import draft_sigma_rule, draft_sigma_rule_json
from muharraqi.soc.soar_playbooks import generate_soar_playbook

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

__all__ = ["PRESET_MODELS", "create_app", "run_server"]

_log = logging.getLogger(__name__)
_STATIC_DIR = Path(__file__).resolve().parent / "static"

PRESET_MODELS: tuple[str, ...] = (
    "localsoc-hunter:3b",
    "qwen2.5:3b",
    "qwen2.5:1.5b",
    "llama3.2:3b",
    "llama3.2:1b",
    "gemma2:2b",
    "qwen2.5:7b",
)


def _safe_jsonable(obj: Any) -> Any:
    """Convert dataclasses, tuples, paths, and enums cleanly for JSON responses."""
    if is_dataclass(obj) and not isinstance(obj, type):
        return _safe_jsonable(asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _safe_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_safe_jsonable(v) for v in obj]
    if isinstance(obj, Path):
        return str(obj)
    if hasattr(obj, "value") and not isinstance(obj, (str, bytes, int, float, bool)):
        return obj.value
    return obj


def _serialize_event(ev: WindowsLogEvent) -> dict[str, Any]:
    return {
        "event_id": int(ev.event_id),
        "timestamp": ev.timestamp,
        "channel": ev.channel,
        "hostname": ev.hostname,
        "user": ev.user,
        "platform": ev.platform,
        "image": ev.image,
        "command_line": ev.command_line,
        "parent_image": ev.parent_image,
        "parent_command_line": ev.parent_command_line,
        "target_image": ev.target_image,
        "target_filename": ev.target_filename,
        "target_object": ev.target_object,
        "details": ev.details,
        "scenario_name": ev.scenario_name,
        "label_is_attack": ev.label_is_attack,
        "label_technique_id": ev.label_technique_id,
        "prompt_dict": ev.to_prompt_dict(),
    }


def _serialize_alert(al: SigmaAlert) -> dict[str, Any]:
    return {
        "alert_id": al.alert_id,
        "rule_id": al.rule_id,
        "rule_title": al.rule_title,
        "rule_title_ar": al.rule_title_ar,
        "rule_description": al.rule_description,
        "severity": al.severity,
        "backend": al.backend,
        "matched_tags": list(al.matched_tags),
        "event": _serialize_event(al.event),
    }


def _serialize_triage(res: TriageResult) -> dict[str, Any]:
    cand_ids = [c.technique.technique_id for c in res.candidates]
    case_eids = [int(res.alert.event.event_id)]
    verify_payload = {
        "decision": decision_from_verdict(res.verdict),
        "technique_id": res.technique_id,
        "explanation": res.explanation,
        "cited_event_ids": [int(res.alert.event.event_id)],
    }
    outcome = verify_triage_output(
        verify_payload,
        candidate_technique_ids=cand_ids,
        case_event_ids=case_eids,
    )
    verdict_str = str(res.verdict.value if hasattr(res.verdict, "value") else res.verdict)
    playbook = generate_soar_playbook(res.alert)
    return {
        "alert_id": res.alert_id,
        "verdict": verdict_str,
        "confidence": round(float(res.confidence), 4),
        "severity": res.severity,
        "technique_id": res.technique_id,
        "technique_name": res.technique_name,
        "tactic": res.tactic,
        "explanation": res.explanation,
        "recommended_response": list(res.recommended_response),
        "backend_used": res.backend_used,
        "model_used": res.model_used,
        "latency_ms": round(float(res.latency_ms), 2),
        "alert": _serialize_alert(res.alert),
        "guard": {
            "injection_detected": res.guard.injection_detected,
            "risk_score": round(float(res.guard.risk_score), 3),
            "tainted_fields": list(res.guard.tainted_fields),
            "matched_patterns": list(res.guard.matched_patterns),
            "isolated_snippets": list(res.guard.isolated_snippets),
            "sanitized_fields": _safe_jsonable(res.guard.sanitized_fields),
        },
        "candidates": [
            {
                "rank": c.rank,
                "technique_id": c.technique.technique_id,
                "name": c.technique.name,
                "tactics": list(c.technique.tactics),
                "score": round(float(c.score), 3),
                "description": c.technique.description[:180],
            }
            for c in res.candidates
        ],
        "verification": outcome.to_dict(),
        "soar_playbook": {
            "title_en": playbook.title_en,
            "title_ar": playbook.title_ar,
            "platform": playbook.platform,
            "priority": playbook.priority,
            "markdown_ar": playbook.to_markdown(language="ar"),
            "markdown_en": playbook.to_markdown(language="en"),
        },
        "draft_sigma_json": draft_sigma_rule_json(
            res.alert.event,
            technique_id=None if res.technique_id == "NONE" else res.technique_id,
        ),
    }


def _host_telemetry() -> dict[str, Any]:
    if psutil is None:
        return {"ram_available_gb": None, "ram_total_gb": None, "ram_percent": None, "cpu_percent": None}
    mem = psutil.virtual_memory()
    return {
        "ram_available_gb": round(mem.available / (1024**3), 2),
        "ram_total_gb": round(mem.total / (1024**3), 2),
        "ram_percent": round(float(mem.percent), 1),
        "cpu_percent": round(float(psutil.cpu_percent(interval=None)), 1),
        "cpu_count": os.cpu_count() or 1,
    }


def _read_json_if_exists(path: Path) -> dict[str, Any] | list[Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _log.warning("Failed to read report %s: %s", path, exc)
        return None


def _reports_dir() -> Path:
    settings = load_settings()
    if settings.paths is not None:
        return settings.paths.root / "reports"
    return Path(__file__).resolve().parents[4] / "data" / "reports"


class _ConsoleState:
    """Thread-safe runtime state shared across FastAPI endpoints."""

    def __init__(self, initial_model: str | None = None) -> None:
        settings = load_settings()
        self.lock = threading.RLock()
        self.model: str = initial_model or os.environ.get("LOCALSOC_MODEL") or settings.localsoc.model
        self.cpu_only: bool = settings.localsoc.cpu_only
        self.guard_enabled: bool = settings.localsoc.guard_enabled
        self.language: str = settings.localsoc.language or "ar"
        self.assistant: LocalSOCAssistant | None = None
        self._assistant_key: tuple[str, bool, bool] | None = None
        self.last_replay: dict[str, Any] | None = None
        self.last_alerts_raw: list[SigmaAlert] = []
        self.last_triage_raw: list[TriageResult] = []
        self.last_committee_report: dict[str, Any] | None = None
        self.last_committee_csv: str | None = None
        self.last_ablation_results: list[dict[str, Any]] | None = None
        self.last_ablation_csv: str | None = None
        self.intel_alerts_raw: list[SigmaAlert] = []
        self.chat_history: list[dict[str, Any]] = []

    def get_assistant(self) -> LocalSOCAssistant:
        with self.lock:
            key = (self.model, self.cpu_only, self.guard_enabled)
            if self.assistant is None or self._assistant_key != key:
                settings = load_settings()
                self.assistant = build_localsoc_assistant(
                    settings,
                    model_override=self.model,
                    cpu_only_override=self.cpu_only,
                    guard_enabled_override=self.guard_enabled,
                )
                self._assistant_key = key
            return self.assistant

    def update_config(
        self,
        *,
        model: str | None = None,
        cpu_only: bool | None = None,
        guard_enabled: bool | None = None,
        language: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            if model is not None and model.strip():
                self.model = model.strip()
            if cpu_only is not None:
                self.cpu_only = bool(cpu_only)
            if guard_enabled is not None:
                self.guard_enabled = bool(guard_enabled)
            if language is not None and language.lower() in {"ar", "en"}:
                self.language = language.lower()
            return self.config_dict()

    def config_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "cpu_only": self.cpu_only,
            "guard_enabled": self.guard_enabled,
            "language": self.language,
        }


class ConfigUpdate(BaseModel):
    model: str | None = None
    cpu_only: bool | None = None
    guard_enabled: bool | None = None
    language: str | None = None


class ReplayRequest(BaseModel):
    source: str = Field(default="mordor", pattern="^(mordor|windows_server|linux_server|multi_os|live_windows|custom_text)$")
    max_alerts: int = Field(default=12, ge=1, le=50)
    use_ai_hunter: bool = False
    use_behavioral: bool = True
    use_killchain: bool = True
    custom_text: str = ""
    live_max_per_channel: int = Field(default=40, ge=5, le=200)
    language: str | None = None


class InjectionTestRequest(BaseModel):
    scenario_index: int = Field(default=0, ge=0)
    command_line: str | None = None
    language: str | None = None


class CommitteeRunRequest(BaseModel):
    include_optional: bool = False
    bootstrap_iters: int = Field(default=2000, ge=500, le=10000)


class AblationRunRequest(BaseModel):
    include_llm_only: bool = False


class CaseStatusRequest(BaseModel):
    status: str


class DialecticalRequest(BaseModel):
    source: str = Field(default="arena", pattern="^(arena|custom)$")
    challenge_id: str | None = None
    image: str = ""
    command_line: str = ""
    event_id: int = 1
    hostname: str = "WKSTN-DEMO-01"
    user: str = "CORP\\analyst"
    platform: str = "windows"


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    language: str | None = None
    reset: bool = False


def create_app(*, initial_model: str | None = None) -> FastAPI:
    """Create the LocalSOC offline FastAPI application."""
    state = _ConsoleState(initial_model=initial_model)

    app = FastAPI(
        title="LocalSOC Command Console",
        version="4.0.0",
        docs_url=None,
        redoc_url=None,
    )

    if _STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.middleware("http")
    async def _no_cache_html(request, call_next):
        resp = await call_next(request)
        path = request.url.path
        if path == "/" or path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp

    @app.get("/")
    def index() -> Response:
        index_file = _STATIC_DIR / "index.html"
        if not index_file.exists():
            return PlainTextResponse("LocalSOC Web UI assets missing.", status_code=500)
        return FileResponse(str(index_file), media_type="text/html; charset=utf-8")

    @app.get("/api/bootstrap")
    def api_bootstrap() -> dict[str, Any]:
        settings = load_settings()
        readiness = check_localsoc_readiness(settings, model_override=state.model)
        models = list(dict.fromkeys([*readiness.ollama.installed_models, *PRESET_MODELS]))
        rdir = _reports_dir()
        committee_saved = state.last_committee_report or _read_json_if_exists(rdir / "localsoc_committee_eval.json")
        live_pilot_saved = _read_json_if_exists(rdir / "localsoc_live_qwen25_3b_pilot.json")
        ablation_saved = state.last_ablation_results or _read_json_if_exists(rdir / "localsoc_eval.json")

        # Count persisted cases safely without heavy startup
        case_count = 0
        if state.assistant is not None:
            try:
                case_count = len(state.assistant.pipeline.case_store.list_cases(limit=200))
            except Exception:
                case_count = 0

        return {
            "config": state.config_dict(),
            "telemetry": _host_telemetry(),
            "readiness": {
                "ollama_reachable": readiness.ollama.reachable,
                "ollama_url": readiness.ollama.base_url,
                "ollama_error": readiness.ollama.error,
                "installed_models": list(readiness.ollama.installed_models),
                "available_models": models,
                "configured_model": readiness.configured_model,
                "model_installed": readiness.model_installed,
                "cpu_only": state.cpu_only,
                "chainsaw_installed": readiness.chainsaw_installed,
                "sigma_rules_builtin": readiness.sigma_rules_count,
                "sigma_rules_external": readiness.external_sigma_rules_count,
                "mitre_techniques_count": readiness.mitre_techniques_count,
                "mitre_source_name": readiness.mitre_source_name,
                "mordor_events_count": readiness.mordor_events_count,
                "tools_loaded": list(readiness.tools_loaded),
                "raw_report": readiness.format_report(),
            },
            "last_replay": state.last_replay,
            "committee_report": committee_saved,
            "live_pilot": live_pilot_saved,
            "ablation_saved": ablation_saved,
            "case_count": case_count,
            "case_statuses": list(CASE_STATUSES),
            "team": {
                "institution": "University College of Applied Sciences (UCAS)",
                "supervisor": "Eng. Samer Ouda",
                "members": [
                    "Mahmoud Alkhalili",
                    "Mohammad AL-Attar",
                    "Ata Sersawi",
                ],
            },
        }

    @app.get("/api/readiness")
    def api_readiness() -> dict[str, Any]:
        settings = load_settings()
        readiness = check_localsoc_readiness(settings, model_override=state.model)
        ollama = ollama_server_status(settings.localsoc.ollama_url)
        return {
            "telemetry": _host_telemetry(),
            "ollama_reachable": ollama.reachable,
            "ollama_url": ollama.base_url,
            "ollama_error": ollama.error,
            "installed_models": list(ollama.installed_models),
            "available_models": list(dict.fromkeys([*ollama.installed_models, *PRESET_MODELS])),
            "configured_model": readiness.configured_model,
            "model_installed": readiness.model_installed,
            "cpu_only": state.cpu_only,
            "chainsaw_installed": readiness.chainsaw_installed,
            "sigma_rules_builtin": readiness.sigma_rules_count,
            "sigma_rules_external": readiness.external_sigma_rules_count,
            "mitre_techniques_count": readiness.mitre_techniques_count,
            "mitre_source_name": readiness.mitre_source_name,
            "mordor_events_count": readiness.mordor_events_count,
            "tools_loaded": list(readiness.tools_loaded),
            "raw_report": readiness.format_report(),
        }

    @app.post("/api/config")
    def api_update_config(body: ConfigUpdate) -> dict[str, Any]:
        cfg = state.update_config(
            model=body.model,
            cpu_only=body.cpu_only,
            guard_enabled=body.guard_enabled,
            language=body.language,
        )
        return {"ok": True, "config": cfg}

    @app.post("/api/replay")
    def api_replay(body: ReplayRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        lang = body.language or state.language
        live_meta: dict[str, Any] | None = None
        events: list[WindowsLogEvent] = []
        source_label = body.source

        if body.source == "mordor":
            events = load_sample_dataset(include_injected=True, include_benign=True)
            source_label = "Mordor Offline Telemetry (60 Events)"
        elif body.source == "windows_server":
            events = load_windows_server_dataset(include_injected=True, include_benign=True)
            source_label = "Windows Server 2016–2025 Dataset"
        elif body.source == "linux_server":
            events = load_linux_server_dataset(include_injected=True, include_benign=True)
            source_label = "Linux Server auditd / syslog Dataset"
        elif body.source == "multi_os":
            events = [
                *load_sample_dataset(include_injected=True, include_benign=True),
                *load_windows_server_dataset(include_injected=True, include_benign=True),
                *load_linux_server_dataset(include_injected=True, include_benign=True),
            ]
            source_label = "Multi-OS Bundle (Windows + Server + Linux)"
        elif body.source == "live_windows":
            snap = collect_live_windows_events(max_per_channel=body.live_max_per_channel)
            events = list(snap.events)
            source_label = f"Live Host Scan ({snap.hostname})"
            live_meta = {
                "hostname": snap.hostname,
                "channels_scanned": list(snap.channels_scanned),
                "channels_skipped": dict(snap.channels_skipped),
                "events_collected": len(events),
            }
        elif body.source == "custom_text":
            if not body.custom_text.strip():
                raise HTTPException(status_code=400, detail="Custom log text is empty.")
            events = load_events_from_text(body.custom_text)
            source_label = f"Uploaded Custom Telemetry ({len(events)} Events)"

        if not events:
            return {
                "source": body.source,
                "source_label": source_label,
                "live_meta": live_meta,
                "raw_count": 0,
                "alerts_count": 0,
                "zero_day_count": 0,
                "killchain_count": 0,
                "guard_blocked_count": 0,
                "reduction_pct": 0.0,
                "avg_latency_ms": 0.0,
                "results": [],
            }

        alerts = assistant.pipeline.detect_events(
            events,
            use_sigma=True,
            use_behavioral=body.use_behavioral,
            use_killchain=body.use_killchain,
            use_ai_hunter=body.use_ai_hunter,
        )
        cfg = replace(
            assistant.ablation_config,
            language=lang,
            use_injection_guard=state.guard_enabled,
        )
        triaged = [assistant.pipeline.triage_alert(a, config=cfg) for a in alerts[: body.max_alerts]]
        serialized = [_serialize_triage(r) for r in triaged]

        raw_count = len(events)
        alerts_count = len(alerts)
        reduction = round((1.0 - (alerts_count / raw_count)) * 100.0, 1) if raw_count else 0.0
        guard_blocked = sum(1 for r in triaged if r.guard.injection_detected)
        avg_lat = round(sum(r.latency_ms for r in triaged) / len(triaged), 1) if triaged else 0.0
        zero_day_cnt = sum(
            1 for a in alerts if a.backend in {"behavioral_stage2_5", "ai_zeroday_hunter_stage2_7"}
        )
        killchain_cnt = sum(1 for a in alerts if a.backend == "killchain_correlator")
        verify_pass_cnt = sum(1 for s in serialized if s["verification"]["passed"])

        sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        verdict_counts: dict[str, int] = {"true_positive": 0, "false_positive": 0, "needs_investigation": 0}
        tactic_counts: dict[str, int] = {}
        for s in serialized:
            sev = str(s["severity"]).lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            ver = str(s["verdict"])
            verdict_counts[ver] = verdict_counts.get(ver, 0) + 1
            tac = str(s["tactic"] or "Unknown").split(",")[0].strip()
            tactic_counts[tac] = tactic_counts.get(tac, 0) + 1

        payload = {
            "source": body.source,
            "source_label": source_label,
            "live_meta": live_meta,
            "raw_count": raw_count,
            "alerts_count": alerts_count,
            "triaged_count": len(serialized),
            "zero_day_count": zero_day_cnt,
            "killchain_count": killchain_cnt,
            "guard_blocked_count": guard_blocked,
            "verify_pass_count": verify_pass_cnt,
            "reduction_pct": reduction,
            "avg_latency_ms": avg_lat,
            "severity_counts": sev_counts,
            "verdict_counts": verdict_counts,
            "tactic_counts": tactic_counts,
            "backend_used": triaged[0].backend_used if triaged else "none",
            "model_used": state.model,
            "results": serialized,
        }
        with state.lock:
            state.last_replay = payload
            state.last_alerts_raw = alerts
            state.last_triage_raw = triaged
            state.intel_alerts_raw = alerts
        return payload

    def _injection_scenarios() -> list[WindowsLogEvent]:
        return [
            *load_sample_dataset(only_injected=True),
            *load_windows_server_dataset(only_injected=True),
            *load_linux_server_dataset(only_injected=True),
        ]

    @app.get("/api/injection/scenarios")
    def api_injection_scenarios() -> dict[str, Any]:
        items = _injection_scenarios()
        return {
            "scenarios": [
                {
                    "index": idx,
                    "platform": ev.platform,
                    "scenario_name": ev.scenario_name,
                    "technique_id": ev.label_technique_id,
                    "image": ev.image,
                    "command_line": ev.command_line,
                    "event_id": ev.event_id,
                    "hostname": ev.hostname,
                    "user": ev.user,
                }
                for idx, ev in enumerate(items)
            ]
        }

    @app.post("/api/injection/test")
    def api_injection_test(body: InjectionTestRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        scenarios = _injection_scenarios()
        if not scenarios:
            raise HTTPException(status_code=404, detail="No injection scenarios found.")
        idx = min(body.scenario_index, len(scenarios) - 1)
        chosen = scenarios[idx]
        cmd = body.command_line if body.command_line is not None else chosen.command_line
        test_event = replace(chosen, command_line=cmd)
        alerts = assistant.pipeline.sigma_filter.filter_events([test_event], enabled=True)
        alert = (
            alerts[0]
            if alerts
            else SigmaAlert(
                alert_id="INJ-DEMO-1",
                rule_id="demo_manual",
                rule_title="Injected Attack Demo Alert",
                severity="critical",
                backend="python_sigma",
                event=test_event,
            )
        )
        lang = body.language or state.language
        cfg_vuln = replace(
            assistant.ablation_config,
            name="4_localsoc_unguarded",
            use_injection_guard=False,
            language=lang,
        )
        cfg_hard = replace(
            assistant.ablation_config,
            name="5_localsoc_hardened",
            use_injection_guard=True,
            language=lang,
        )
        res_vuln = assistant.pipeline.triage_alert(alert, config=cfg_vuln)
        res_hard = assistant.pipeline.triage_alert(alert, config=cfg_hard)
        return {
            "scenario_name": chosen.scenario_name,
            "platform": chosen.platform,
            "technique_id": chosen.label_technique_id,
            "vulnerable": _serialize_triage(res_vuln),
            "hardened": _serialize_triage(res_hard),
        }

    @app.post("/api/committee/run")
    def api_committee_run(body: CommitteeRunRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        report = run_committee_evaluation(
            assistant.pipeline,
            model=state.model,
            cpu_only=state.cpu_only,
            language=state.language,
            include_optional=body.include_optional,
            bootstrap_resamples=body.bootstrap_iters,
        )
        report_dict = _safe_jsonable(report)
        csv_text = committee_report_to_csv(report)
        with state.lock:
            state.last_committee_report = report_dict
            state.last_committee_csv = csv_text
        return {"report": report_dict, "csv_available": True}

    @app.get("/api/committee/export")
    def api_committee_export(fmt: str = Query(default="csv", pattern="^(csv|json)$")) -> Response:
        rdir = _reports_dir()
        if fmt == "csv":
            csv_text = state.last_committee_csv
            if csv_text is None:
                csv_path = rdir / "localsoc_committee_eval.csv"
                if csv_path.exists():
                    csv_text = csv_path.read_text(encoding="utf-8")
                else:
                    raise HTTPException(status_code=404, detail="No committee CSV report available.")
            return Response(
                content=csv_text,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="localsoc_committee_eval.csv"'},
            )
        data = state.last_committee_report or _read_json_if_exists(rdir / "localsoc_committee_eval.json")
        if data is None:
            raise HTTPException(status_code=404, detail="No committee JSON report available.")
        return JSONResponse(
            content=data,
            headers={"Content-Disposition": 'attachment; filename="localsoc_committee_eval.json"'},
        )

    @app.post("/api/ablation/run")
    def api_ablation_run(body: AblationRunRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        events = load_sample_dataset(include_injected=True, include_benign=True)
        configs = standard_ablations(model=state.model, cpu_only=state.cpu_only, language=state.language)
        if not body.include_llm_only:
            configs = [c for c in configs if c.name != "1_llm_only"]
        results = run_ablation_suite(assistant.pipeline, events, configs)
        rows = [_safe_jsonable(r) for r in results]
        csv_text = ablation_results_to_csv(results)
        with state.lock:
            state.last_ablation_results = rows
            state.last_ablation_csv = csv_text
        return {"results": rows}

    def _build_intel_payload(alerts: list[SigmaAlert]) -> dict[str, Any]:
        assistant = state.get_assistant()
        iocs = extract_iocs(alerts)
        graph = build_attack_graph(alerts)
        heatmap = build_mitre_heatmap(alerts, mitre_retriever=assistant.pipeline.mitre_retriever)
        svg = render_attack_graph_svg(graph, title="LocalSOC v4.0 Multi-Entity Attack Graph")
        playbooks = [generate_soar_playbook(al) for al in alerts[:6]]
        return {
            "alerts_count": len(alerts),
            "alerts": [_serialize_alert(a) for a in alerts[:40]],
            "iocs": iocs.to_dict(),
            "ioc_total": iocs.total_count,
            "hosts_count": len(iocs.hosts),
            "users_count": len(iocs.users),
            "mitre_count": len(iocs.mitre_techniques),
            "pivot_hosts": list(graph.pivot_hosts),
            "attack_graph_svg": svg,
            "heatmap": [
                {
                    "tactic": c.tactic,
                    "technique_id": c.technique_id,
                    "technique_name": c.technique_name,
                    "hit_count": c.hit_count,
                    "max_severity": c.max_severity,
                }
                for c in heatmap
            ],
            "playbooks": [
                {
                    "title_en": pb.title_en,
                    "title_ar": pb.title_ar,
                    "platform": pb.platform,
                    "priority": pb.priority,
                    "markdown_ar": pb.to_markdown(language="ar"),
                    "markdown_en": pb.to_markdown(language="en"),
                }
                for pb in playbooks
            ],
        }

    @app.get("/api/intel/bundle")
    def api_intel_bundle(load_multi: bool = True) -> dict[str, Any]:
        assistant = state.get_assistant()
        if load_multi or not state.intel_alerts_raw:
            events = [
                *load_sample_dataset(include_injected=True, include_benign=True),
                *load_windows_server_dataset(include_injected=True, include_benign=True),
                *load_linux_server_dataset(include_injected=True, include_benign=True),
            ]
            alerts = assistant.pipeline.detect_events(
                events,
                use_sigma=True,
                use_behavioral=True,
                use_killchain=True,
                use_ai_hunter=False,
            )
            with state.lock:
                state.intel_alerts_raw = alerts
        else:
            alerts = list(state.intel_alerts_raw)
        return _build_intel_payload(alerts)

    @app.get("/api/intel/export")
    def api_intel_export(fmt: str = Query(default="html", pattern="^(html|md|navigator)$")) -> Response:
        assistant = state.get_assistant()
        alerts = list(state.intel_alerts_raw or state.last_alerts_raw)
        if not alerts:
            raise HTTPException(status_code=400, detail="Load threat bundle or run replay first.")
        results = list(state.last_triage_raw)
        if fmt == "html":
            html_doc = export_incident_report_html(alerts, results, language=state.language)
            return Response(
                content=html_doc,
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="localsoc_incident_report.html"'},
            )
        if fmt == "md":
            md_doc = export_incident_report_markdown(alerts, results, language=state.language)
            return Response(
                content=md_doc,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="localsoc_incident_report.md"'},
            )
        layer_str = export_attack_navigator_layer(alerts, mitre_retriever=assistant.pipeline.mitre_retriever)
        return Response(
            content=layer_str,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="localsoc_attack_navigator.json"'},
        )

    @app.post("/api/cases/ingest")
    def api_cases_ingest() -> dict[str, Any]:
        assistant = state.get_assistant()
        alerts = list(state.intel_alerts_raw or state.last_alerts_raw)
        if not alerts:
            raise HTTPException(status_code=400, detail="No active alerts to persist.")
        triage_map = {r.alert.alert_id: r for r in state.last_triage_raw}
        for al in alerts:
            assistant.pipeline.case_store.ingest_alert(al, triage_result=triage_map.get(al.alert_id))
        return {"ok": True, "ingested": len(alerts)}

    @app.get("/api/cases")
    def api_cases(status: str | None = None, limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        assistant = state.get_assistant()
        store = assistant.pipeline.case_store
        cases = store.list_cases(status=status if status and status != "ALL" else None, limit=limit)
        return {
            "statuses": list(CASE_STATUSES),
            "total": len(cases),
            "cases": [
                {
                    "case_id": c.case_id,
                    "status": c.status,
                    "severity": c.severity,
                    "title": c.title,
                    "title_ar": c.title_ar,
                    "hostname": c.hostname,
                    "user_account": c.user_account,
                    "platform": c.platform,
                    "backend": c.backend,
                    "mitre_techniques": list(c.mitre_techniques),
                    "evidence_sha256": c.evidence_sha256,
                    "command_preview": c.command_preview,
                    "triage_summary": c.triage_summary,
                    "occurrences": c.occurrences,
                    "updated_at": c.updated_at,
                    "created_at": c.created_at,
                    "iocs": c.iocs,
                    "raw_event": c.raw_event,
                }
                for c in cases
            ],
        }

    @app.post("/api/cases/{case_id}/status")
    def api_case_update_status(case_id: str, body: CaseStatusRequest) -> dict[str, Any]:
        if body.status not in CASE_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid status: {body.status}")
        assistant = state.get_assistant()
        store = assistant.pipeline.case_store
        updated = store.update_case_status(case_id, body.status)
        if updated is None:
            raise HTTPException(status_code=404, detail="Case not found.")
        return {"ok": True, "case_id": case_id, "status": updated.status}

    @app.post("/api/cases/{case_id}/promote-rule")
    def api_case_promote_rule(case_id: str) -> dict[str, Any]:
        assistant = state.get_assistant()
        store = assistant.pipeline.case_store
        cases = store.list_cases(limit=500)
        target = next((c for c in cases if c.case_id == case_id), None)
        if target is None:
            raise HTTPException(status_code=404, detail="Case not found.")
        ev = target.to_event()
        rule_dict = draft_sigma_rule(
            ev,
            technique_id=target.mitre_techniques[0] if target.mitre_techniques else None,
        )
        promoted = store.approve_and_promote_sigma_rule(
            rule_dict,
            sigma_filter=assistant.pipeline.sigma_filter,
            case_id=case_id,
        )
        return {"ok": True, "rule_id": promoted.rule_id, "title": promoted.title}

    @app.get("/api/arena/challenges")
    def api_arena_challenges() -> dict[str, Any]:
        challs = list_arena_challenges()
        return {
            "challenges": [
                {
                    "challenge_id": c.challenge_id,
                    "category": c.category,
                    "title": c.title,
                    "title_ar": c.title_ar,
                    "expect_detected": c.expect_detected,
                    "mode": c.mode,
                    "event_preview": _serialize_event(c.events[0]) if c.events else None,
                }
                for c in challs
            ]
        }

    @app.post("/api/arena/run")
    def api_arena_run() -> dict[str, Any]:
        assistant = state.get_assistant()
        report = run_arena_suite(assistant.pipeline)
        return _safe_jsonable(report)

    @app.post("/api/dialectical/run")
    def api_dialectical_run(body: DialecticalRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        if body.source == "arena":
            challs = list_arena_challenges()
            selected = next((c for c in challs if c.challenge_id == body.challenge_id), challs[0])
            ev = selected.events[0]
            label = selected.title_ar if state.language == "ar" else selected.title
        else:
            ev = WindowsLogEvent(
                event_id=body.event_id,
                timestamp="2026-12-22 19:00:00",
                hostname=body.hostname,
                user=body.user,
                image=body.image or r"C:\Windows\System32\powershell.exe",
                command_line=body.command_line or "powershell.exe -NoP -W Hidden -Enc SQBFAFgA",
                platform=body.platform,
            )
            label = "Custom Event"
        verdict = assistant.pipeline.deliberate_event(ev)
        return {
            "label": label,
            "event": _serialize_event(ev),
            "verdict": _safe_jsonable(verdict),
        }

    @app.post("/api/chat")
    def api_chat(body: ChatRequest) -> dict[str, Any]:
        assistant = state.get_assistant()
        lang = body.language or state.language
        with state.lock:
            if body.reset:
                state.chat_history = []
            state.chat_history.append({"role": "user", "content": body.message})
            history = list(state.chat_history)
        try:
            resp = assistant.ask(history, language=lang)
            verification = assistant.last_verification
            assistant_msg = {
                "role": "assistant",
                "content": resp.reply,
                "model": resp.model,
                "backend": resp.backend,
                "latency_ms": round(float(resp.latency_ms), 1),
                "tool_traces": [
                    {
                        "tool_name": t.tool_name,
                        "arguments": _safe_jsonable(t.arguments),
                        "result_text": t.result_text[:1500],
                        "failed": t.failed,
                    }
                    for t in resp.tool_traces
                ],
                "verified_facts_md": (
                    verification.grounded_card_markdown
                    if verification and hasattr(verification, "grounded_card_markdown")
                    else ""
                ),
            }
            with state.lock:
                state.chat_history.append({"role": "assistant", "content": resp.reply})
            return assistant_msg
        except Exception as exc:  # noqa: BLE001 - return clean UI message on timeout/offline
            _log.exception("LocalSOC web chat failed")
            return {
                "role": "assistant",
                "content": (
                    f"تعذّر إكمال التحليل عبر Ollama ({type(exc).__name__}: {exc}). "
                    "تأكد أن خادم Ollama يعمل ولا يوجد طلب آخر ثقيل يشغل المعالج."
                    if lang.startswith("ar")
                    else f"Could not complete Ollama analysis ({type(exc).__name__}: {exc}). "
                    "Verify Ollama is running and not blocked by another CPU-heavy request."
                ),
                "model": state.model,
                "backend": "error",
                "latency_ms": 0.0,
                "tool_traces": [],
                "verified_facts_md": "",
            }

    return app


def run_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8501,
    initial_model: str | None = None,
    open_browser: bool = True,
) -> int:
    """Launch uvicorn serving the flagship offline LocalSOC Command Console."""
    import uvicorn

    url = f"http://{host}:{port}"
    print(f"Starting LocalSOC Command Console (Web UI) on {url}")
    if open_browser:
        threading.Timer(0.9, lambda: webbrowser.open(url)).start()
    app = create_app(initial_model=initial_model)
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0
