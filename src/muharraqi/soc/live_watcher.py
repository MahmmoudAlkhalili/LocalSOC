"""LocalSOC v4.0 Pillar 3: Continuous Real-Time Background Telemetry Watcher.

Monitors live Windows EventLogs/Sysmon AND/OR a local SIEM drop-inbox folder for new
``.json`` / ``.jsonl`` / ``.log`` / ``.txt`` telemetry files, deduplicates seen events,
runs LocalSOC's multi-stage detection pipeline, and persists alerts into SQLite Cases.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from muharraqi.soc.case_store import CaseRecord, LocalSOCCaseStore
from muharraqi.soc.linux_audit import parse_linux_audit_logs
from muharraqi.soc.live_windows import collect_live_windows_events
from muharraqi.soc.log_loader import load_events_from_text
from muharraqi.soc.models import WindowsLogEvent

if TYPE_CHECKING:
    from muharraqi.soc.pipeline import LocalSOCPipeline

__all__ = [
    "LiveSOCWatcher",
    "WatcherPollSummary",
    "WatcherStatus",
]


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class WatcherPollSummary:
    """Result summary from a single telemetry poll cycle."""

    polled_at: str
    new_events_scanned: int
    alerts_detected: int
    cases_upserted: tuple[CaseRecord, ...]
    files_ingested: tuple[str, ...]
    error: str = ""


@dataclass(frozen=True, slots=True)
class WatcherStatus:
    """Live operational telemetry of the continuous background watcher."""

    running: bool
    poll_interval_seconds: float
    watch_dir: str
    watch_live_windows: bool
    use_ai_hunter: bool
    total_polls: int
    total_events_scanned: int
    total_alerts_detected: int
    last_poll_at: str
    last_error: str


class LiveSOCWatcher:
    """Thread-safe continuous telemetry poller & SIEM drop-folder ingester."""

    def __init__(
        self,
        pipeline: LocalSOCPipeline,
        case_store: LocalSOCCaseStore,
        *,
        watch_dir: str | Path | None = None,
        watch_live_windows: bool = True,
        use_ai_hunter: bool = False,
        poll_interval_seconds: float = 30.0,
        max_windows_per_channel: int = 15,
    ) -> None:
        self.pipeline = pipeline
        self.case_store = case_store
        self.watch_dir: Path | None = Path(watch_dir) if watch_dir else None
        self.watch_live_windows = watch_live_windows
        self.use_ai_hunter = use_ai_hunter
        self.poll_interval_seconds = max(2.0, float(poll_interval_seconds))
        self.max_windows_per_channel = max(1, max_windows_per_channel)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen_event_hashes: set[str] = set()
        self._seen_files: dict[str, float] = {}
        self._total_polls = 0
        self._total_events = 0
        self._total_alerts = 0
        self._last_poll_at = ""
        self._last_error = ""

    @staticmethod
    def _event_hash(ev: WindowsLogEvent) -> str:
        raw = f"{ev.timestamp}|{ev.event_id}|{ev.hostname}|{ev.user}|{ev.image}|{ev.command_line}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def _collect_inbox_events(self) -> tuple[list[WindowsLogEvent], list[str]]:
        if self.watch_dir is None:
            return [], []
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        events: list[WindowsLogEvent] = []
        ingested: list[str] = []
        for path in sorted(self.watch_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix.lower() not in {".json", ".jsonl", ".log", ".txt"}:
                continue
            mtime = path.stat().st_mtime
            key = str(path.resolve())
            if self._seen_files.get(key) == mtime:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            parsed: list[WindowsLogEvent] = []
            if path.suffix.lower() in {".json", ".jsonl"}:
                try:
                    parsed = load_events_from_text(text)
                except Exception:  # noqa: BLE001
                    parsed = []
            if not parsed:
                parsed = parse_linux_audit_logs(text)
            events.extend(parsed)
            self._seen_files[key] = mtime
            ingested.append(path.name)
        return events, ingested

    def poll_once(self) -> WatcherPollSummary:
        """Run one synchronous poll across live Windows logs and the SIEM inbox folder."""
        now = _utc_now()
        raw_events: list[WindowsLogEvent] = []
        files_ingested: list[str] = []
        err_msg = ""

        try:
            inbox_evs, files_ingested = self._collect_inbox_events()
            raw_events.extend(inbox_evs)
            if self.watch_live_windows:
                snap = collect_live_windows_events(
                    max_per_channel=self.max_windows_per_channel
                )
                raw_events.extend(snap.events)
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)

        fresh_events: list[WindowsLogEvent] = []
        with self._lock:
            for ev in raw_events:
                h = self._event_hash(ev)
                if h in self._seen_event_hashes:
                    continue
                self._seen_event_hashes.add(h)
                fresh_events.append(ev)
            # Keep seen cache bounded on long-running daemons
            if len(self._seen_event_hashes) > 10_000:
                self._seen_event_hashes = set(list(self._seen_event_hashes)[-5_000:])

        alerts = (
            self.pipeline.detect_events(
                fresh_events,
                use_sigma=True,
                use_behavioral=True,
                use_killchain=len(fresh_events) >= 2,
                use_ai_hunter=self.use_ai_hunter,
            )
            if fresh_events
            else []
        )
        cases = tuple(self.case_store.ingest_alert(al) for al in alerts)

        with self._lock:
            self._total_polls += 1
            self._total_events += len(fresh_events)
            self._total_alerts += len(alerts)
            self._last_poll_at = now
            self._last_error = err_msg

        return WatcherPollSummary(
            polled_at=now,
            new_events_scanned=len(fresh_events),
            alerts_detected=len(alerts),
            cases_upserted=cases,
            files_ingested=tuple(files_ingested),
            error=err_msg,
        )

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval_seconds)

    def start(self) -> bool:
        """Start continuous background polling thread (idempotent)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop, name="localsoc-live-watcher", daemon=True
            )
            self._thread.start()
            return True

    def stop(self, *, timeout_seconds: float = 3.0) -> None:
        """Signal the background polling thread to stop cleanly."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_seconds)

    def status(self) -> WatcherStatus:
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            return WatcherStatus(
                running=running,
                poll_interval_seconds=self.poll_interval_seconds,
                watch_dir=str(self.watch_dir) if self.watch_dir else "",
                watch_live_windows=self.watch_live_windows,
                use_ai_hunter=self.use_ai_hunter,
                total_polls=self._total_polls,
                total_events_scanned=self._total_events,
                total_alerts_detected=self._total_alerts,
                last_poll_at=self._last_poll_at,
                last_error=self._last_error,
            )
