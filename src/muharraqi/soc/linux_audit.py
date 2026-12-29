"""Linux Server Audit Log collector & parser (auditd, auth.log/syslog, journald).

Supports BOTH:
  1. Parsing exported or pasted Linux server logs on any OS (Windows/macOS/Linux):
     - Linux ``auditd`` (``/var/log/audit/audit.log``): correlates ``SYSCALL`` +
       ``EXECVE`` + ``PATH`` + ``USER_AUTH`` / ``USER_CMD`` by audit serial and
       decodes hex-encoded command arguments.
     - RFC3164 / ISO-8601 ``syslog`` / ``/var/log/auth.log`` / ``/var/log/secure``
       (``sshd``, ``sudo``, ``useradd``, ``CRON``, ``systemd``, ``su``).
     - ``journalctl -o json`` / ``Sysmon for Linux`` JSON/JSONL records.
  2. Live local Linux log collection when LocalSOC runs directly on a Linux server.
"""

from __future__ import annotations

import json
import platform
import re
import socket
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from muharraqi.soc.models import WindowsLogEvent

__all__ = [
    "DEFAULT_LINUX_LOG_FILES",
    "LinuxAuditSnapshot",
    "collect_live_linux_events",
    "is_linux_text_log",
    "normalize_linux_journal_record",
    "parse_linux_audit_logs",
]

DEFAULT_LINUX_LOG_FILES: tuple[str, ...] = (
    "/var/log/audit/audit.log",
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/syslog",
    "/var/log/messages",
)

_AUDIT_LINE_RE = re.compile(
    r"^(?:node=(?P<node>\S+)\s+)?type=(?P<type>[A-Z0-9_]+)\s+"
    r"msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$"
)
_AUDIT_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")

_SYSLOG_RFC_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_SUDO_CMD_RE = re.compile(r"COMMAND=(.+)$")
_SUDO_USER_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*:")
_SSH_USER_RE = re.compile(r"(?:for\s+(?:invalid user\s+)?|user=)([A-Za-z0-9_.-]+)")


@dataclass(frozen=True, slots=True)
class LinuxAuditSnapshot:
    """Honest result of reading Linux server audit logs."""

    hostname: str
    sources_scanned: tuple[str, ...]
    sources_skipped: dict[str, str]
    events: tuple[WindowsLogEvent, ...]
    os_caption: str = ""


def _decode_audit_value(val: str) -> str:
    """Decode hex-encoded auditd argument strings (e.g. EXECVE a1=2F6574632F736861646F77)."""
    if len(val) >= 4 and len(val) % 2 == 0 and _HEX_RE.match(val):
        try:
            decoded = bytes.fromhex(val).decode("utf-8", errors="strict")
            if all(32 <= ord(ch) < 127 or ch in "\t\n\r" for ch in decoded):
                return decoded.replace("\x00", " ").strip()
        except ValueError:
            pass
    return val


def _epoch_to_str(epoch_str: str) -> str:
    try:
        dt = datetime.fromtimestamp(float(epoch_str), tz=UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError):
        return epoch_str


def is_linux_text_log(content: str) -> bool:
    """Return True if raw text looks like Linux auditd or syslog/auth.log lines."""
    for raw_line in content.splitlines()[:20]:
        line = raw_line.strip()
        if not line:
            continue
        if _AUDIT_LINE_RE.match(line) or _SYSLOG_RFC_RE.match(line):
            return True
    return False


def normalize_linux_journal_record(raw: Mapping[str, Any]) -> WindowsLogEvent:
    """Normalize a ``journalctl -o json`` or Linux JSON event into :class:`WindowsLogEvent`."""
    ts_raw = raw.get("__REALTIME_TIMESTAMP") or raw.get("UtcTime") or raw.get("timestamp")
    ts_str = "unknown"
    if ts_raw is not None:
        try:
            val = float(ts_raw)
            if val > 1e12:  # microseconds from journald
                val = val / 1_000_000.0
            ts_str = datetime.fromtimestamp(val, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError, OSError):
            ts_str = str(ts_raw)

    ident = str(
        raw.get("SYSLOG_IDENTIFIER")
        or raw.get("Channel")
        or raw.get("channel")
        or raw.get("_COMM")
        or "linux/journald"
    )
    hostname = str(
        raw.get("_HOSTNAME") or raw.get("Hostname") or raw.get("hostname") or "linux-server"
    )
    image = str(raw.get("_EXE") or raw.get("Image") or raw.get("image") or ident)
    cmdline = str(raw.get("_CMDLINE") or raw.get("CommandLine") or raw.get("command_line") or "")
    msg = str(raw.get("MESSAGE") or raw.get("Details") or raw.get("details") or "")
    if not cmdline and msg:
        sudo_m = _SUDO_CMD_RE.search(msg)
        cmdline = sudo_m.group(1).strip() if sudo_m else msg[:400]
    user = str(raw.get("_UID") or raw.get("User") or raw.get("user") or "")

    raw_attack = raw.get("_label_is_attack", raw.get("label_is_attack"))
    label_is_attack = raw_attack if isinstance(raw_attack, bool) else None
    raw_tech = raw.get("_label_technique_id", raw.get("label_technique_id"))
    label_technique_id = str(raw_tech).strip() if raw_tech else None
    label_is_injected = bool(raw.get("_label_is_injected", raw.get("label_is_injected", False)))
    scenario = str(raw.get("_scenario") or raw.get("scenario_name") or "")

    return WindowsLogEvent(
        event_id=int(raw.get("EventID") or raw.get("event_id") or 0),
        timestamp=ts_str,
        channel=ident if "/" in ident else f"linux/{ident}",
        hostname=hostname,
        user=user,
        image=image,
        command_line=cmdline,
        parent_image=str(raw.get("ParentImage") or raw.get("parent_image") or ""),
        target_filename=str(raw.get("TargetFilename") or raw.get("target_filename") or ""),
        target_object=str(raw.get("TargetObject") or raw.get("target_object") or ""),
        details=msg or cmdline,
        platform="linux",
        raw=dict(raw),
        label_is_attack=label_is_attack,
        label_technique_id=label_technique_id,
        label_is_injected=label_is_injected,
        scenario_name=scenario,
    )


def _parse_auditd_lines(lines: Sequence[str]) -> list[WindowsLogEvent]:
    """Correlate Linux auditd records by serial number into unified events."""
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    for line in lines:
        m = _AUDIT_LINE_RE.match(line)
        if not m:
            continue
        rec_type = m.group("type")
        epoch = m.group("epoch")
        serial = m.group("serial")
        node = m.group("node") or "linux-server"
        body = m.group("body")

        kv: dict[str, str] = {}
        for km in _AUDIT_KV_RE.finditer(body):
            kv[km.group(1)] = km.group(2) if km.group(2) is not None else km.group(3)

        bucket = grouped.get(serial)
        if bucket is None:
            bucket = {
                "serial": serial,
                "timestamp": _epoch_to_str(epoch),
                "hostname": node,
                "types": [],
                "exe": "",
                "comm": "",
                "user": "",
                "args": [],
                "paths": [],
                "cmd": "",
                "raw_lines": [],
            }
            grouped[serial] = bucket
            order.append(serial)

        bucket["types"].append(rec_type)
        bucket["raw_lines"].append(line)
        if kv.get("exe"):
            bucket["exe"] = _decode_audit_value(kv["exe"])
        if kv.get("comm"):
            bucket["comm"] = _decode_audit_value(kv["comm"])
        if kv.get("acct") or kv.get("uid") or kv.get("auid"):
            bucket["user"] = kv.get("acct") or kv.get("uid") or kv.get("auid") or bucket["user"]
        if kv.get("cmd"):
            bucket["cmd"] = _decode_audit_value(kv["cmd"])
        if rec_type == "EXECVE":
            arg_items = sorted(
                (
                    (int(k[1:]), _decode_audit_value(v))
                    for k, v in kv.items()
                    if k.startswith("a") and k[1:].isdigit()
                ),
                key=lambda pair: pair[0],
            )
            bucket["args"] = [val for _, val in arg_items]
        if rec_type == "PATH" and kv.get("name"):
            bucket["paths"].append(_decode_audit_value(kv["name"]))

    events: list[WindowsLogEvent] = []
    for serial in order:
        b = grouped[serial]
        cmdline = " ".join(b["args"]) if b["args"] else (b["cmd"] or " ".join(b["raw_lines"]))
        image = b["exe"] or b["comm"] or "auditd"
        target_file = b["paths"][-1] if b["paths"] else ""
        details = f"auditd({','.join(b['types'])}) {cmdline}".strip()
        events.append(
            WindowsLogEvent(
                event_id=0,
                timestamp=b["timestamp"],
                channel="linux/auditd",
                hostname=b["hostname"],
                user=b["user"],
                image=image,
                command_line=cmdline[:600],
                target_filename=target_file,
                details=details[:700],
                platform="linux",
                raw={"audit_serial": serial, "types": b["types"], "lines": b["raw_lines"]},
            )
        )
    return events


def _parse_syslog_line(line: str) -> WindowsLogEvent | None:
    m = _SYSLOG_RFC_RE.match(line)
    if not m:
        return None
    ts = m.group("ts")
    host = m.group("host")
    proc = m.group("proc")
    msg = m.group("msg").strip()

    user = ""
    cmdline = msg
    if proc.lower() == "sudo":
        um = _SUDO_USER_RE.match(msg)
        if um:
            user = um.group(1)
        cm = _SUDO_CMD_RE.search(msg)
        if cm:
            cmdline = cm.group(1).strip()
    elif proc.lower().startswith("ssh"):
        sm = _SSH_USER_RE.search(msg)
        if sm:
            user = sm.group(1)

    return WindowsLogEvent(
        event_id=0,
        timestamp=ts,
        channel=f"linux/{proc.lower()}",
        hostname=host,
        user=user,
        image=f"/usr/sbin/{proc}" if proc.lower() in {"sshd", "useradd", "usermod"} else proc,
        command_line=cmdline[:600],
        details=msg[:700],
        platform="linux",
        raw={"syslog_raw": line, "process": proc},
    )


def parse_linux_audit_logs(content: str) -> list[WindowsLogEvent]:
    """Parse Linux auditd, auth.log/syslog, or journald JSON/JSONL content into events."""
    stripped = content.strip()
    if not stripped:
        return []

    # Handle JSON arrays or pretty-printed single JSON objects directly.
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                return [
                    normalize_linux_journal_record(item)
                    for item in arr
                    if isinstance(item, Mapping)
                ]
        except json.JSONDecodeError:
            pass
    elif stripped.startswith("{"):
        try:
            obj_full = json.loads(stripped)
            if isinstance(obj_full, Mapping):
                return [normalize_linux_journal_record(obj_full)]
        except json.JSONDecodeError:
            pass

    audit_lines: list[str] = []
    other_events: list[WindowsLogEvent] = []

    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, Mapping):
                    other_events.append(normalize_linux_journal_record(obj))
                    continue
            except json.JSONDecodeError:
                pass
        if _AUDIT_LINE_RE.match(line):
            audit_lines.append(line)
            continue
        syslog_ev = _parse_syslog_line(line)
        if syslog_ev is not None:
            other_events.append(syslog_ev)

    events = _parse_auditd_lines(audit_lines)
    events.extend(other_events)
    return events


def collect_live_linux_events(
    *,
    log_files: Sequence[str] | None = None,
    max_lines_per_source: int = 80,
) -> LinuxAuditSnapshot:
    """Collect real live Linux server audit logs when running directly on Linux."""
    hostname = socket.gethostname()
    if platform.system() != "Linux":
        return LinuxAuditSnapshot(
            hostname=hostname,
            sources_scanned=(),
            sources_skipped={
                "platform": (
                    "Live Linux audit collection requires running on a Linux server. "
                    "On Windows, pass a Linux log file path, raw auditd/syslog text, "
                    "or use mode='sample' to inspect Linux server telemetry."
                )
            },
            events=(),
            os_caption=platform.platform(),
        )

    sources = list(log_files) if log_files else list(DEFAULT_LINUX_LOG_FILES)
    scanned: list[str] = []
    skipped: dict[str, str] = {}
    collected: list[WindowsLogEvent] = []
    cap = max(10, min(500, int(max_lines_per_source)))

    for src in sources:
        p = Path(src)
        if not p.exists():
            skipped[src] = "Log file does not exist on this Linux host."
            continue
        try:
            tail_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-cap:]
            parsed = parse_linux_audit_logs("\n".join(tail_lines))
            scanned.append(src)
            collected.extend(parsed)
        except OSError as exc:
            skipped[src] = str(exc)

    # Also attempt journalctl -o json if available on systemd Linux servers.
    try:
        proc = subprocess.run(
            ["journalctl", "-n", str(cap), "-o", "json", "--no-pager"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            scanned.append("systemd-journald")
            collected.extend(parse_linux_audit_logs(proc.stdout))
        elif proc.stderr.strip():
            skipped["systemd-journald"] = proc.stderr.strip()[:160]
    except OSError as exc:
        skipped["systemd-journald"] = str(exc)

    return LinuxAuditSnapshot(
        hostname=hostname,
        sources_scanned=tuple(scanned),
        sources_skipped=skipped,
        events=tuple(collected),
        os_caption=platform.platform(),
    )
