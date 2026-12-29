"""LocalSOC v4.0 Pillar 2: Persistent SQLite Case Management & Closed-Loop Self-Learning.

Pure stdlib ``sqlite3`` incident database giving analysts:
  1. Deduplicated incident tracking (OPEN / INVESTIGATING / CONTAINED / FALSE_POSITIVE / CLOSED).
  2. Cryptographic evidence hashing (SHA-256) and historical IOC cross-case correlation.
  3. Closed-Loop Self-Learning:
     - One-click promotion of auto-drafted Zero-Day Sigma rules into ``custom_sigma_rules.json``
       with immediate hot-reload into Stage 2 (converting an 8s LLM 0-day hit into <1ms Sigma!).
     - One-click benign analyst feedback that updates ``LocalUEBABaseline`` to silence repeat FPs.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from muharraqi.soc.attack_graph import extract_iocs
from muharraqi.soc.models import SigmaAlert, SigmaRule, TriageResult, WindowsLogEvent
from muharraqi.soc.sigma_filter import SigmaFilterEngine
from muharraqi.soc.ueba_baseline import LocalUEBABaseline

__all__ = [
    "CASE_STATUSES",
    "CaseRecord",
    "LocalSOCCaseStore",
]

CASE_STATUSES: tuple[str, ...] = (
    "OPEN",
    "INVESTIGATING",
    "CONTAINED",
    "FALSE_POSITIVE",
    "CLOSED",
)


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class CaseRecord:
    """One persistent SOC incident case stored in SQLite."""

    case_id: str
    fingerprint: str
    created_at: str
    updated_at: str
    status: str
    severity: str
    title: str
    title_ar: str
    hostname: str
    user_account: str
    platform: str
    backend: str
    mitre_techniques: tuple[str, ...]
    iocs: dict[str, list[str]]
    evidence_sha256: str
    command_preview: str
    triage_summary: str
    occurrences: int
    raw_event: dict[str, Any]

    def to_event(self) -> WindowsLogEvent:
        """Reconstruct a ``WindowsLogEvent`` from the persisted JSON payload."""
        ev = self.raw_event
        return WindowsLogEvent(
            event_id=int(ev.get("event_id") or 0),
            timestamp=str(ev.get("timestamp") or self.created_at),
            channel=str(ev.get("channel") or "LocalSOC"),
            hostname=str(ev.get("hostname") or self.hostname),
            user=str(ev.get("user") or self.user_account),
            image=str(ev.get("image") or ""),
            command_line=str(ev.get("command_line") or ""),
            parent_image=str(ev.get("parent_image") or ""),
            parent_command_line=str(ev.get("parent_command_line") or ""),
            target_image=str(ev.get("target_image") or ""),
            target_filename=str(ev.get("target_filename") or ""),
            target_object=str(ev.get("target_object") or ""),
            details=str(ev.get("details") or ""),
            platform=str(ev.get("platform") or self.platform),
        )


class LocalSOCCaseStore:
    """Thread-safe SQLite Case Management & Closed-Loop Learning store."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_str = str(db_path)
        self._lock = threading.Lock()
        if self._db_str != ":memory:":
            Path(self._db_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_str, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if self._db_str != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    fingerprint TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    title_ar TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    user_account TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    mitre_json TEXT NOT NULL,
                    iocs_json TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL,
                    command_preview TEXT NOT NULL,
                    triage_summary TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    event_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS case_notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    author TEXT NOT NULL,
                    note TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS learned_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    feedback_type TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
                CREATE INDEX IF NOT EXISTS idx_cases_host ON cases(hostname);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _fingerprint(alert: SigmaAlert) -> str:
        ev = alert.event
        seed = (
            f"{(ev.hostname or '').lower()}|{(ev.user or '').lower()}|"
            f"{alert.rule_id}|{(ev.image or '').lower()}|{(ev.command_line or '')[:140]}"
        )
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> CaseRecord:
        return CaseRecord(
            case_id=str(row["case_id"]),
            fingerprint=str(row["fingerprint"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            status=str(row["status"]),
            severity=str(row["severity"]),
            title=str(row["title"]),
            title_ar=str(row["title_ar"]),
            hostname=str(row["hostname"]),
            user_account=str(row["user_account"]),
            platform=str(row["platform"]),
            backend=str(row["backend"]),
            mitre_techniques=tuple(json.loads(str(row["mitre_json"]))),
            iocs=dict(json.loads(str(row["iocs_json"]))),
            evidence_sha256=str(row["evidence_sha256"]),
            command_preview=str(row["command_preview"]),
            triage_summary=str(row["triage_summary"]),
            occurrences=int(row["occurrences"]),
            raw_event=dict(json.loads(str(row["event_json"]))),
        )

    def ingest_alert(
        self,
        alert: SigmaAlert,
        *,
        triage_result: TriageResult | None = None,
    ) -> CaseRecord:
        """Create a new deduplicated SOC case or increment occurrences on an existing one."""
        fp = self._fingerprint(alert)
        now = _utc_now()
        ev = alert.event
        ev_payload = {
            "event_id": ev.event_id,
            "timestamp": ev.timestamp,
            "channel": ev.channel,
            "hostname": ev.hostname,
            "user": ev.user,
            "image": ev.image,
            "command_line": ev.command_line,
            "parent_image": ev.parent_image,
            "parent_command_line": ev.parent_command_line,
            "target_image": ev.target_image,
            "target_filename": ev.target_filename,
            "target_object": ev.target_object,
            "details": ev.details,
            "platform": ev.platform,
        }
        digest = hashlib.sha256(
            json.dumps(ev_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        iocs = extract_iocs([alert]).to_dict()
        triage_txt = ""
        if triage_result is not None:
            triage_txt = (
                f"[{triage_result.verdict.value} | {triage_result.confidence:.0%} | "
                f"{triage_result.technique_id}] {triage_result.explanation}"
            )[:500]
        else:
            triage_txt = alert.rule_description[:500]

        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute("SELECT * FROM cases WHERE fingerprint = ?", (fp,)).fetchone()
            if row is not None:
                cur.execute(
                    """
                    UPDATE cases
                    SET updated_at = ?, occurrences = occurrences + 1,
                        triage_summary = CASE WHEN ? != '' THEN ? ELSE triage_summary END
                    WHERE fingerprint = ?
                    """,
                    (now, triage_txt, triage_txt, fp),
                )
                self._conn.commit()
                updated = cur.execute(
                    "SELECT * FROM cases WHERE fingerprint = ?", (fp,)
                ).fetchone()
                assert updated is not None
                return self._row_to_case(updated)

            cnt_row = cur.execute("SELECT COUNT(*) FROM cases").fetchone()
            next_num = (int(cnt_row[0]) if cnt_row else 0) + 1
            case_id = f"CASE-{next_num:04d}"
            cmd_preview = (ev.command_line or ev.details or ev.image)[:240]
            cur.execute(
                """
                INSERT INTO cases (
                    case_id, fingerprint, created_at, updated_at, status, severity,
                    title, title_ar, hostname, user_account, platform, backend,
                    mitre_json, iocs_json, evidence_sha256, command_preview,
                    triage_summary, occurrences, event_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    case_id,
                    fp,
                    now,
                    now,
                    "OPEN",
                    (alert.severity or "medium").lower(),
                    alert.rule_title,
                    alert.rule_title_ar or alert.rule_title,
                    ev.hostname or "unknown-host",
                    ev.user or "unknown-user",
                    (ev.platform or "windows").lower(),
                    alert.backend,
                    json.dumps(list(alert.mitre_techniques), ensure_ascii=False),
                    json.dumps(iocs, ensure_ascii=False),
                    digest,
                    cmd_preview,
                    triage_txt,
                    json.dumps(ev_payload, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            inserted = cur.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
            assert inserted is not None
            return self._row_to_case(inserted)

    def get_case(self, case_id: str) -> CaseRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
            return self._row_to_case(row) if row is not None else None

    def list_cases(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[CaseRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status.upper() != "ALL":
            clauses.append("status = ?")
            params.append(status.upper())
        if severity and severity.lower() != "all":
            clauses.append("severity = ?")
            params.append(severity.lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM cases {where} ORDER BY updated_at DESC, case_id DESC LIMIT ?"
        params.append(max(1, limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row_to_case(r) for r in rows]

    def update_case_status(
        self,
        case_id: str,
        status: str,
        *,
        note: str = "",
        author: str = "SOC Analyst",
    ) -> CaseRecord | None:
        norm_status = status.strip().upper()
        if norm_status not in CASE_STATUSES:
            raise ValueError(f"Unsupported case status: {status!r}")
        now = _utc_now()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?",
                (norm_status, now, case_id),
            )
            if note.strip():
                cur.execute(
                    "INSERT INTO case_notes (case_id, created_at, author, note) "
                    "VALUES (?, ?, ?, ?)",
                    (case_id, now, author, note.strip()),
                )
            self._conn.commit()
            row = cur.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            return self._row_to_case(row) if row is not None else None

    def add_case_note(self, case_id: str, note: str, *, author: str = "SOC Analyst") -> None:
        if not note.strip():
            return
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO case_notes (case_id, created_at, author, note) VALUES (?, ?, ?, ?)",
                (case_id, now, author, note.strip()),
            )
            self._conn.execute(
                "UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id)
            )
            self._conn.commit()

    def get_case_notes(self, case_id: str) -> list[tuple[str, str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT created_at, author, note FROM case_notes "
                "WHERE case_id = ? ORDER BY id DESC",
                (case_id,),
            ).fetchall()
            return [(str(r[0]), str(r[1]), str(r[2])) for r in rows]

    def find_related_cases(
        self, ioc_query: str, *, exclude_case_id: str = "", limit: int = 20
    ) -> list[CaseRecord]:
        """Search historical cases sharing an IP, hostname, account, or MITRE technique."""
        q = ioc_query.strip()
        if not q:
            return []
        like = f"%{q}%"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM cases
                WHERE case_id != ?
                  AND (hostname LIKE ? OR user_account LIKE ? OR iocs_json LIKE ?
                       OR mitre_json LIKE ? OR command_preview LIKE ?)
                ORDER BY updated_at DESC LIMIT ?
                """,
                (exclude_case_id, like, like, like, like, like, max(1, limit)),
            ).fetchall()
            return [self._row_to_case(r) for r in rows]

    def approve_and_promote_sigma_rule(
        self,
        rule_dict: Mapping[str, Any],
        *,
        sigma_filter: SigmaFilterEngine | None = None,
        case_id: str = "",
    ) -> SigmaRule:
        """Closed-Loop Learning: approve a drafted 0-day rule and hot-load it into Stage 2."""
        if sigma_filter is None:
            raise ValueError("sigma_filter instance is required to hot-load custom rules.")
        promoted = sigma_filter.promote_custom_rule(rule_dict)
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO learned_feedback "
                "(created_at, feedback_type, rule_id, case_id, payload_json) "
                "VALUES (?, 'APPROVED_SIGMA_RULE', ?, ?, ?)",
                (now, promoted.rule_id, case_id, json.dumps(dict(rule_dict), ensure_ascii=False)),
            )
            if case_id:
                self._conn.execute(
                    "INSERT INTO case_notes (case_id, created_at, author, note) "
                    "VALUES (?, ?, 'Closed-Loop Engine', ?)",
                    (
                        case_id,
                        now,
                        f"Approved & hot-loaded Sigma rule {promoted.rule_id} into Stage 2.",
                    ),
                )
            self._conn.commit()
        return promoted

    def mark_case_benign_and_learn(
        self,
        case_id: str,
        *,
        ueba_baseline: LocalUEBABaseline | None = None,
        note: str = "Verified benign administrative behavior; learned into UEBA baseline.",
    ) -> CaseRecord | None:
        """Closed-Loop FP Suppression: mark case FALSE_POSITIVE and update UEBA baseline."""
        rec = self.update_case_status(case_id, "FALSE_POSITIVE", note=note)
        if rec is None:
            return None
        ev = rec.to_event()
        if ueba_baseline is not None:
            ueba_baseline.learn_benign_events([ev])
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO learned_feedback "
                "(created_at, feedback_type, rule_id, case_id, payload_json) "
                "VALUES (?, 'BENIGN_ALLOWLIST', '', ?, ?)",
                (
                    now,
                    case_id,
                    json.dumps(
                        {"hostname": ev.hostname, "user": ev.user, "image": ev.image},
                        ensure_ascii=False,
                    ),
                ),
            )
            self._conn.commit()
        return rec

    def get_metrics(self) -> dict[str, int]:
        """Return summary KPI counts across cases and closed-loop learning actions."""
        with self._lock:
            cur = self._conn.cursor()
            total = int(cur.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
            by_status = {
                str(r[0]): int(r[1])
                for r in cur.execute("SELECT status, COUNT(*) FROM cases GROUP BY status")
            }
            promoted = int(
                cur.execute(
                    "SELECT COUNT(*) FROM learned_feedback "
                    "WHERE feedback_type = 'APPROVED_SIGMA_RULE'"
                ).fetchone()[0]
            )
            benign_learned = int(
                cur.execute(
                    "SELECT COUNT(*) FROM learned_feedback "
                    "WHERE feedback_type = 'BENIGN_ALLOWLIST'"
                ).fetchone()[0]
            )
            return {
                "total_cases": total,
                "open": by_status.get("OPEN", 0),
                "investigating": by_status.get("INVESTIGATING", 0),
                "contained": by_status.get("CONTAINED", 0),
                "false_positive": by_status.get("FALSE_POSITIVE", 0),
                "closed": by_status.get("CLOSED", 0),
                "promoted_sigma_rules": promoted,
                "benign_ueba_learned": benign_learned,
            }
