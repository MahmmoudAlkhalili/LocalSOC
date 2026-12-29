"""Stage 2.6: Multi-Event Kill-Chain Correlator (LocalSOC v2 Brain).

Detects stealthy, low-and-slow multi-stage intrusions where EVERY individual event
looks benign on its own (bypassing signature AV/EDR like Windows Defender), but
their progression across MITRE ATT&CK tactics on the same ``(hostname, user)``
within a sliding time window reveals an active intrusion campaign:
  e.g. Discovery -> Collection -> Exfiltration
       Discovery -> Credential_Access -> C2_Exfiltration
       Discovery -> Persistence_PrivEsc -> Defense_Evasion
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from muharraqi.soc.models import SigmaAlert, WindowsLogEvent

__all__ = [
    "KillChainCorrelator",
    "KillChainIncident",
    "classify_event_tactics",
]


@dataclass(frozen=True, slots=True)
class KillChainIncident:
    """One correlated multi-stage intrusion campaign on a single host/user."""

    incident_id: str
    hostname: str
    user: str
    platform: str
    tactics: tuple[str, ...]
    events: tuple[WindowsLogEvent, ...]
    start_time: str
    end_time: str
    severity: str
    mitre_techniques: tuple[str, ...]
    narrative_en: str
    narrative_ar: str


_TACTIC_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "Discovery",
        "T1082",
        re.compile(
            r"(?i)(?:\b(?:whoami|nltest|ipconfig|systeminfo|quser|qwinsta|dsquery|adfind)\b|"
            r"\bnet\s+(?:group|user|localgroup|view|share|accounts)\b|"
            r"\b(?:arp\s+-a|route\s+print|uname\s+-a|ss\s+-[a-z]*[tnup][a-z]*|"
            r"netstat\s+-[a-z]*[anop][a-z]*|ip\s+a\b|ps\s+aux\w*|ps\s+-ef\b|"
            r"cat\s+/etc/passwd|find\s+/\s+-perm|ls\s+-la\s+/home)\b|"
            r"\bget-ad(?:user|computer|group|domain)\b)"
        ),
    ),
    (
        "Collection",
        "T1560",
        re.compile(
            r"(?i)(?:\b(?:compress-archive|makecab|7z(?:\.exe)?\s+a|rar\s+a|zip\s+-r|"
            r"tar\s+-[a-z]*c[a-z]*f)\b|"
            r"\b(?:robocopy|xcopy|copy-item)\b.*(?:\\temp\\|\\public\\|\\programdata\\)|"
            r"\bcp\s+-r\b.*(?:/tmp/|/dev/shm/))"
        ),
    ),
    (
        "Credential_Access",
        "T1552",
        re.compile(
            r"(?i)(?:\.ssh[/\\]id_|\.aws[/\\]credentials|\.kube[/\\]config|"
            r"login\s+data|local\s+state|\\chrome\\user\s+data|\bklist\b|"
            r"\bvaultcmd\b|\bcmdkey\s+/list\b|\blsass\b|/etc/shadow|\bntds\.dit\b|"
            r"serviceaccount/token|169\.254\.169\.254|\bkeychain\b|\bsecrets?\b)"
        ),
    ),
    (
        "Persistence_PrivEsc",
        "T1053",
        re.compile(
            r"(?i)(?:\bschtasks(?:\.exe)?\s+/create\b|\bcrontab\b|\bsystemctl\s+enable\b|"
            r"\breg(?:\.exe)?\s+add\b.*\\run|\bsc(?:\.exe)?\s+create\b|"
            r"\buseradd\b|\busermod\s+-ag\b|\bchmod\s+(?:u\+s|4755|\+x\s+/tmp/)|\bsudoers\b|"
            r"authorized_keys)"
        ),
    ),
    (
        "Defense_Evasion",
        "T1070",
        re.compile(
            r"(?i)(?:--headless|--silent|\b-w\s+(?:1|hidden)\b|-windowstyle\s+hidden|"
            r"\bunset\s+histfile\b|\bhistory\s+-c\b|\bwevtutil\s+cl\b|\bauditctl\s+-d\b|"
            r"\battrib\s+\+h\b|\bdel\s+/f\s+/q\b.*\\temp\\|\brm\s+-rf?\s+(?:/tmp/|/var/log/)|"
            r"\bshred\s+-u\b)"
        ),
    ),
    (
        "C2_Exfiltration",
        "T1041",
        re.compile(
            r"(?i)(?:\b(?:rclone|scp|sftp|rsync|ftp|curl|wget|invoke-restmethod|"
            r"invoke-webrequest|iwr|irm|nc|ncat|cloudflared|chisel|ngrok)\b"
            r".*(?:https?://|\b(?!127\.|10\.|0\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
            r"(?:\d{1,3}\.){3}\d{1,3}\b|-t\s+|--upload-file|-f\s+file=@|--data-binary|"
            r"-method\s+post|tunnel|@)|"
            r"\bssh\s+.*-r\s+\d+:)"
        ),
    ),
)

_TACTIC_AR: dict[str, str] = {
    "Discovery": "استكشاف البيئة",
    "Collection": "تجميع وأرشفة البيانات",
    "Credential_Access": "الوصول لبيانات الاعتماد",
    "Persistence_PrivEsc": "الاستمرارية / تصعيد الصلاحيات",
    "Defense_Evasion": "التخفّي ومسح الآثار",
    "C2_Exfiltration": "التواصل الخارجي / تهريب البيانات",
}

_BENIGN_EXCLUSION_RE = re.compile(
    r"(?i)(?:\bpytest\b|\bgit\s+(?:status|pull|push|commit|log)\b|"
    r"\bapi\.github\.com/repos\b|\bstatus\.cloudflare\.com\b|\bsystemctl\s+status\b|"
    r"\bget-winevent\b|\bchannelsjson\b|\bvisudo\s+-c\b|\bcrontab\s+-l\b|"
    r"\bdocker\s+ps\b|\bkubectl\s+get\s+pods\b|\bapt-get\s+update\b|"
    r"https?://(?:127\.0\.0\.1|localhost)(?::\d+)?\b|\bhealthcheck\b|"
    r"\bcat\s+/root/\.ssh/authorized_keys\b)"
)


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    cleaned = ts.strip().replace("Z", "+00:00")
    for candidate in (cleaned, cleaned.replace(" ", "T")):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt.replace(tzinfo=None)
        except ValueError:
            continue
    return None


def classify_event_tactics(event: WindowsLogEvent) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return ``(tactics, mitre_ids)`` observed as behavioral micro-signals on an event."""
    blob = f"{event.image} {event.command_line} {event.details} {event.target_object}".strip()
    if not blob or _BENIGN_EXCLUSION_RE.search(blob):
        return (), ()
    tactics: list[str] = []
    techs: list[str] = []
    for tactic_name, default_tid, pattern in _TACTIC_PATTERNS:
        if pattern.search(blob):
            tactics.append(tactic_name)
            techs.append(default_tid)
    return tuple(tactics), tuple(techs)


_CorrelEntry = tuple[datetime | None, WindowsLogEvent, tuple[str, ...], tuple[str, ...]]


class KillChainCorrelator:
    """Dual-window & multi-account campaign detector (per-actor, per-host, and slow-burn APT)."""

    def __init__(
        self,
        *,
        window_minutes: int = 30,
        slow_window_minutes: int = 240,
        min_distinct_tactics: int = 3,
    ) -> None:
        self.window = timedelta(minutes=max(1, window_minutes))
        self.slow_window = timedelta(minutes=max(window_minutes, slow_window_minutes))
        self.min_distinct_tactics = max(2, min_distinct_tactics)

    @staticmethod
    def _partition_windows(
        entries: list[_CorrelEntry], window: timedelta
    ) -> list[list[_CorrelEntry]]:
        ordered = sorted(entries, key=lambda item: item[0] or datetime.min)
        windows: list[list[_CorrelEntry]] = []
        for entry in ordered:
            if not windows:
                windows.append([entry])
                continue
            first_dt = windows[-1][0][0]
            cur_dt = entry[0]
            if first_dt is not None and cur_dt is not None and (cur_dt - first_dt) > window:
                windows.append([entry])
            else:
                windows[-1].append(entry)
        return windows

    @staticmethod
    def _summarize_window(
        win: list[_CorrelEntry],
    ) -> tuple[list[WindowsLogEvent], list[str], list[str]]:
        ordered_tactics: list[str] = []
        ordered_techs: list[str] = []
        win_events: list[WindowsLogEvent] = []
        for _, ev, tacs, tids in win:
            win_events.append(ev)
            for t in tacs:
                if t not in ordered_tactics:
                    ordered_tactics.append(t)
            for tid in tids:
                if tid not in ordered_techs:
                    ordered_techs.append(tid)
        return win_events, ordered_tactics, ordered_techs

    def correlate_events(self, events: Iterable[WindowsLogEvent]) -> list[KillChainIncident]:
        """Identify multi-stage, account-switching, and slow-burn intrusion campaigns."""
        by_actor: dict[tuple[str, str], list[_CorrelEntry]] = defaultdict(list)
        by_host: dict[str, list[_CorrelEntry]] = defaultdict(list)

        for ev in events:
            tactics, techs = classify_event_tactics(ev)
            if not tactics:
                continue
            host_key = (ev.hostname or "unknown-host").strip().lower()
            user_key = (ev.user or "unknown-user").strip().lower()
            entry: _CorrelEntry = (_parse_ts(ev.timestamp), ev, tactics, techs)
            by_actor[(host_key, user_key)].append(entry)
            by_host[host_key].append(entry)

        incidents: list[KillChainIncident] = []
        covered_signatures: set[tuple[str, str, str]] = set()
        inc_idx = 1

        def _add_incident(
            win_events: list[WindowsLogEvent],
            ordered_tactics: list[str],
            ordered_techs: list[str],
            *,
            mode_label_en: str,
            mode_label_ar: str,
            user_label: str,
        ) -> None:
            nonlocal inc_idx
            first_ev = win_events[0]
            last_ev = win_events[-1]
            sig = (first_ev.hostname.lower(), first_ev.timestamp, last_ev.timestamp)
            if sig in covered_signatures:
                return
            covered_signatures.add(sig)
            tac_set = set(ordered_tactics)
            severity = (
                "critical"
                if len(tac_set) >= 3 or "C2_Exfiltration" in tac_set
                else "high"
            )
            chain_en = " -> ".join(ordered_tactics)
            chain_ar = " ← ".join(_TACTIC_AR.get(t, t) for t in ordered_tactics)
            narrative_en = (
                f"{mode_label_en} detected on {first_ev.hostname} "
                f"({user_label}) across {len(win_events)} events: {chain_en}."
            )
            narrative_ar = (
                f"تم رصد {mode_label_ar} على {first_ev.hostname} "
                f"({user_label}) عبر {len(win_events)} أحداث متتابعة: {chain_ar}."
            )
            incidents.append(
                KillChainIncident(
                    incident_id=f"CHAIN-{inc_idx:04d}",
                    hostname=first_ev.hostname,
                    user=user_label,
                    platform=first_ev.platform,
                    tactics=tuple(ordered_tactics),
                    events=tuple(win_events),
                    start_time=first_ev.timestamp,
                    end_time=last_ev.timestamp,
                    severity=severity,
                    mitre_techniques=tuple(ordered_techs),
                    narrative_en=narrative_en,
                    narrative_ar=narrative_ar,
                )
            )
            inc_idx += 1

        # Pass 1: Fast per-actor correlation (30 min window)
        for (_, _), entries in by_actor.items():
            for win in self._partition_windows(entries, self.window):
                win_events, ordered_tactics, ordered_techs = self._summarize_window(win)
                tac_set = set(ordered_tactics)
                is_campaign = len(tac_set) >= self.min_distinct_tactics or (
                    len(win_events) >= 2
                    and "C2_Exfiltration" in tac_set
                    and bool(tac_set & {"Credential_Access", "Collection"})
                )
                if is_campaign:
                    _add_incident(
                        win_events,
                        ordered_tactics,
                        ordered_techs,
                        mode_label_en="Multi-stage kill-chain campaign",
                        mode_label_ar="سلسلة هجوم متعددة المراحل",
                        user_label=win_events[0].user or "unknown",
                    )

        # Pass 2: Host-level multi-account pivot correlation (catches privilege/user switching)
        for _, entries in by_host.items():
            for win in self._partition_windows(entries, self.window):
                distinct_users = {
                    (ev.user or "unknown").strip().lower() for _, ev, _, _ in win
                }
                if len(distinct_users) < 2:
                    continue
                win_events, ordered_tactics, ordered_techs = self._summarize_window(win)
                tac_set = set(ordered_tactics)
                if (
                    len(tac_set) >= self.min_distinct_tactics
                    and bool(tac_set & {"C2_Exfiltration", "Credential_Access"})
                ):
                    users_str = " -> ".join(
                        dict.fromkeys((e.user or "unknown") for e in win_events)
                    )
                    _add_incident(
                        win_events,
                        ordered_tactics,
                        ordered_techs,
                        mode_label_en="Multi-account host-pivot kill-chain campaign",
                        mode_label_ar="سلسلة هجوم مع تبديل الحسابات على نفس الخادم",
                        user_label=f"users={users_str}",
                    )

        # Pass 3: Slow-burn APT per-actor correlation (4-hour horizon, >=4 distinct tactics + exfil)
        for (_, _), entries in by_actor.items():
            for win in self._partition_windows(entries, self.slow_window):
                win_events, ordered_tactics, ordered_techs = self._summarize_window(win)
                tac_set = set(ordered_tactics)
                if len(tac_set) >= 4 and "C2_Exfiltration" in tac_set:
                    _add_incident(
                        win_events,
                        ordered_tactics,
                        ordered_techs,
                        mode_label_en="Slow-burn APT kill-chain campaign",
                        mode_label_ar="سلسلة هجوم APT بطيئة متعددة المراحل",
                        user_label=win_events[0].user or "unknown",
                    )

        # Pass 4: Slow-burn multi-account host APT (4h horizon, >=2 users, >=4 tactics + exfil)
        for _, entries in by_host.items():
            for win in self._partition_windows(entries, self.slow_window):
                distinct_users = {
                    (ev.user or "unknown").strip().lower() for _, ev, _, _ in win
                }
                if len(distinct_users) < 2:
                    continue
                win_events, ordered_tactics, ordered_techs = self._summarize_window(win)
                tac_set = set(ordered_tactics)
                if len(tac_set) >= 4 and "C2_Exfiltration" in tac_set:
                    users_str = " -> ".join(
                        dict.fromkeys((e.user or "unknown") for e in win_events)
                    )
                    _add_incident(
                        win_events,
                        ordered_tactics,
                        ordered_techs,
                        mode_label_en="Slow-burn multi-account APT kill-chain campaign",
                        mode_label_ar="سلسلة هجوم APT بطيئة متعددة الحسابات على نفس الخادم",
                        user_label=f"users={users_str}",
                    )

        return incidents

    def correlate_to_alerts(self, events: Sequence[WindowsLogEvent]) -> list[SigmaAlert]:
        """Convert correlated Kill-Chain incidents into synthetic critical SigmaAlerts."""
        incidents = self.correlate_events(events)
        alerts: list[SigmaAlert] = []
        for inc in incidents:
            step_lines = " | ".join(
                f"[{e.timestamp}] {(e.command_line or e.details or e.image)[:90]}"
                for e in inc.events[:6]
            )
            anchor = inc.events[-1]
            synth_event = WindowsLogEvent(
                event_id=anchor.event_id,
                timestamp=inc.end_time or anchor.timestamp,
                channel=anchor.channel,
                hostname=inc.hostname,
                user=inc.user,
                image=anchor.image,
                command_line=anchor.command_line,
                parent_image=anchor.parent_image,
                details=f"{inc.narrative_en} Steps: {step_lines}",
                platform=inc.platform,
                raw={
                    "killchain_incident_id": inc.incident_id,
                    "killchain_tactics": list(inc.tactics),
                    "killchain_event_count": len(inc.events),
                },
            )
            chain_str = " -> ".join(inc.tactics)
            alerts.append(
                SigmaAlert(
                    alert_id=inc.incident_id,
                    rule_id="killchain-multi-stage-campaign",
                    rule_title=f"Multi-Stage Kill-Chain Campaign ({chain_str})",
                    rule_title_ar=f"سلسلة هجوم متعددة المراحل ({chain_str})",
                    rule_description=inc.narrative_en,
                    severity=inc.severity,
                    event=synth_event,
                    mitre_techniques=inc.mitre_techniques or ("T1041",),
                    matched_tags=inc.tactics,
                    backend="killchain_correlator",
                )
            )
        return alerts
