"""Local SQLite UEBA Behavioral Baseline (LocalSOC v2 Brain).

Learns normal host/process and ``(parent -> child)`` lineage frequencies completely
offline in a tiny SQLite database (no cloud, no GPU) so Stage 2.5 Behavioral Engine
can boost risk when a never-before-seen binary or lineage appears on a learned host.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path

from muharraqi.soc.models import WindowsLogEvent

__all__ = ["DEFAULT_UEBA_DB_PATH", "LocalUEBABaseline"]

DEFAULT_UEBA_DB_PATH = Path(r"D:\Muharraqi\data\localsoc_ueba.db")


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower().strip("\"' ")


class LocalUEBABaseline:
    """Lightweight persistent SQLite baseline tracking normal host execution profiles."""

    def __init__(self, db_path: str | Path = ":memory:", *, min_host_events: int = 10) -> None:
        self.db_path = str(db_path)
        self.min_host_events = max(1, min_host_events)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_totals (
                    hostname TEXT PRIMARY KEY,
                    event_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_processes (
                    hostname TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    seen_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hostname, process_name)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_lineages (
                    hostname TEXT NOT NULL,
                    parent_name TEXT NOT NULL,
                    child_name TEXT NOT NULL,
                    seen_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hostname, parent_name, child_name)
                )
                """
            )

    def learn_benign_events(self, events: Iterable[WindowsLogEvent]) -> int:
        """Record normal/benign events into the host behavioral baseline.

        Events explicitly labeled ``label_is_attack is True`` are automatically skipped
        to prevent baseline poisoning.
        """
        learned = 0
        with self._conn:
            for ev in events:
                if ev.label_is_attack is True:
                    continue
                host = (ev.hostname or "default-host").strip().lower()
                child = _basename(ev.image)
                parent = _basename(ev.parent_image)
                self._conn.execute(
                    """
                    INSERT INTO host_totals (hostname, event_count)
                    VALUES (?, 1)
                    ON CONFLICT(hostname) DO UPDATE SET event_count = event_count + 1
                    """,
                    (host,),
                )
                if child:
                    self._conn.execute(
                        """
                        INSERT INTO host_processes (hostname, process_name, seen_count)
                        VALUES (?, ?, 1)
                        ON CONFLICT(hostname, process_name)
                        DO UPDATE SET seen_count = seen_count + 1
                        """,
                        (host, child),
                    )
                if parent and child:
                    self._conn.execute(
                        """
                        INSERT INTO host_lineages (hostname, parent_name, child_name, seen_count)
                        VALUES (?, ?, ?, 1)
                        ON CONFLICT(hostname, parent_name, child_name)
                        DO UPDATE SET seen_count = seen_count + 1
                        """,
                        (host, parent, child),
                    )
                learned += 1
        return learned

    def rarity_bonus(self, event: WindowsLogEvent) -> tuple[int, tuple[str, ...]]:
        """Compute UEBA rarity score boost if ``event`` is unseen on a trained host."""
        host = (event.hostname or "default-host").strip().lower()
        row = self._conn.execute(
            "SELECT event_count FROM host_totals WHERE hostname = ?",
            (host,),
        ).fetchone()
        if row is None or int(row[0]) < self.min_host_events:
            return 0, ()

        bonus = 0
        reasons: list[str] = []
        child = _basename(event.image)
        parent = _basename(event.parent_image)

        if child:
            prow = self._conn.execute(
                "SELECT seen_count FROM host_processes WHERE hostname = ? AND process_name = ?",
                (host, child),
            ).fetchone()
            if prow is None:
                bonus += 15
                reasons.append(f"ueba_first_time_process:{child}")

        if parent and child:
            lrow = self._conn.execute(
                """
                SELECT seen_count FROM host_lineages
                WHERE hostname = ? AND parent_name = ? AND child_name = ?
                """,
                (host, parent, child),
            ).fetchone()
            if lrow is None:
                bonus += 10
                reasons.append(f"ueba_first_time_lineage:{parent}->{child}")

        return min(20, bonus), tuple(reasons)

    def stats(self) -> dict[str, int]:
        """Return baseline summary counts for diagnostics and UI."""
        hosts = self._conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(event_count), 0) FROM host_totals"
        ).fetchone()
        procs = self._conn.execute("SELECT COUNT(*) FROM host_processes").fetchone()
        lineages = self._conn.execute("SELECT COUNT(*) FROM host_lineages").fetchone()
        return {
            "hosts_profiled": int(hosts[0]) if hosts else 0,
            "events_learned": int(hosts[1]) if hosts else 0,
            "unique_processes": int(procs[0]) if procs else 0,
            "unique_lineages": int(lineages[0]) if lineages else 0,
        }

    def close(self) -> None:
        self._conn.close()
