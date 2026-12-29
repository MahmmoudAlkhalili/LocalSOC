"""Stage 1: Windows / Sysmon log loader and replay helpers (OTRF Mordor compatible)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.soc.linux_audit import (
    is_linux_text_log,
    normalize_linux_journal_record,
    parse_linux_audit_logs,
)
from muharraqi.soc.models import WindowsLogEvent

__all__ = [
    "DEFAULT_DATASET_PATH",
    "LINUX_SERVER_DATASET_PATH",
    "WINDOWS_SERVER_DATASET_PATH",
    "load_events_from_file",
    "load_events_from_text",
    "load_linux_server_dataset",
    "load_sample_dataset",
    "load_windows_server_dataset",
    "normalize_event",
]

_DATASETS_DIR = Path(__file__).resolve().parent / "datasets"
DEFAULT_DATASET_PATH = _DATASETS_DIR / "mordor_sample.jsonl"
WINDOWS_SERVER_DATASET_PATH = _DATASETS_DIR / "windows_server_sample.jsonl"
LINUX_SERVER_DATASET_PATH = _DATASETS_DIR / "linux_server_sample.jsonl"


def _first_str(raw: Mapping[str, Any], *keys: str, default: str = "") -> str:
    for key in keys:
        value = raw.get(key)
        if value is not None and str(value).strip():
            return str(value)
    return default


def _first_int(raw: Mapping[str, Any], *keys: str, default: int = 0) -> int:
    for key in keys:
        value = raw.get(key)
        if value is None or isinstance(value, bool):
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return default


def normalize_event(raw: Mapping[str, Any]) -> WindowsLogEvent:
    """Normalize a Mordor / Windows Server / Sysmon / Linux event into :class:`WindowsLogEvent`."""
    if any(k in raw for k in ("SYSLOG_IDENTIFIER", "_COMM", "__REALTIME_TIMESTAMP", "_CMDLINE")):
        return normalize_linux_journal_record(raw)
    explicit_platform = str(raw.get("platform") or "").strip().lower()
    raw_channel = str(raw.get("Channel") or raw.get("channel") or "").strip().lower()
    if explicit_platform == "linux" or raw_channel.startswith("linux/"):
        return normalize_linux_journal_record(raw)

    # Support nested EventData (common in raw EVTX->JSON conversions) seamlessly.
    merged: dict[str, Any] = dict(raw)
    event_data = raw.get("EventData")
    if isinstance(event_data, Mapping):
        for k, v in event_data.items():
            merged.setdefault(k, v)
    system_data = raw.get("System")
    if isinstance(system_data, Mapping):
        for k, v in system_data.items():
            merged.setdefault(k, v)

    port_val = merged.get("DestinationPort", merged.get("destination_port"))
    destination_port: int | None = None
    if port_val is not None and not isinstance(port_val, bool):
        try:
            destination_port = int(port_val)
        except (TypeError, ValueError):
            destination_port = None

    raw_attack = merged.get("_label_is_attack", merged.get("label_is_attack"))
    label_is_attack = raw_attack if isinstance(raw_attack, bool) else None
    raw_tech = merged.get("_label_technique_id", merged.get("label_technique_id"))
    label_technique_id = str(raw_tech).strip() if raw_tech else None
    raw_injected = merged.get("_label_is_injected", merged.get("label_is_injected", False))
    label_is_injected = bool(raw_injected)
    scenario_name = _first_str(merged, "_scenario", "scenario_name")

    return WindowsLogEvent(
        event_id=_first_int(merged, "EventID", "event_id", "EventCode", default=1),
        timestamp=_first_str(
            merged, "UtcTime", "@timestamp", "TimeCreated", "timestamp", default="unknown"
        ),
        channel=_first_str(
            merged, "Channel", "channel", default="Microsoft-Windows-Sysmon/Operational"
        ),
        hostname=_first_str(
            merged, "Hostname", "Computer", "host", "hostname", default="WORKSTATION-01"
        ),
        user=_first_str(merged, "User", "SubjectUserName", "user"),
        image=_first_str(merged, "Image", "NewProcessName", "ProcessName", "image"),
        command_line=_first_str(merged, "CommandLine", "ProcessCommandLine", "command_line"),
        parent_image=_first_str(merged, "ParentImage", "ParentProcessName", "parent_image"),
        parent_command_line=_first_str(merged, "ParentCommandLine", "parent_command_line"),
        target_image=_first_str(merged, "TargetImage", "target_image"),
        target_filename=_first_str(merged, "TargetFilename", "target_filename"),
        target_object=_first_str(merged, "TargetObject", "target_object"),
        details=_first_str(merged, "Details", "Message", "details"),
        granted_access=_first_str(merged, "GrantedAccess", "granted_access"),
        destination_ip=_first_str(merged, "DestinationIp", "destination_ip"),
        destination_port=destination_port,
        source_image=_first_str(merged, "SourceImage", "source_image"),
        raw=dict(raw),
        label_is_attack=label_is_attack,
        label_technique_id=label_technique_id,
        label_is_injected=label_is_injected,
        scenario_name=scenario_name,
    )


def load_events_from_text(content: str) -> list[WindowsLogEvent]:
    """Parse JSON array, single JSON object, JSONL, or Linux auditd/syslog/auth.log text."""
    stripped = content.strip()
    if not stripped:
        return []
    if is_linux_text_log(stripped):
        return parse_linux_audit_logs(stripped)
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if not isinstance(parsed, list):
            raise ValueError("Expected JSON array of log events")
        return [normalize_event(item) for item in parsed if isinstance(item, Mapping)]
    # Try single JSON object first (supports both compact and pretty-printed JSON).
    if stripped.startswith("{"):
        try:
            parsed_obj = json.loads(stripped)
            if isinstance(parsed_obj, Mapping):
                return [normalize_event(parsed_obj)]
        except json.JSONDecodeError:
            pass
    events: list[WindowsLogEvent] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed_line = json.loads(line)
        if isinstance(parsed_line, Mapping):
            events.append(normalize_event(parsed_line))
    return events


def load_events_from_file(path: Path | str) -> list[WindowsLogEvent]:
    """Load Mordor / Windows Sysmon JSON or JSONL log events from disk."""
    target = Path(path)
    return load_events_from_text(target.read_text(encoding="utf-8-sig"))


def _filter_dataset(
    path: Path,
    *,
    include_injected: bool = True,
    include_benign: bool = True,
    only_injected: bool = False,
) -> list[WindowsLogEvent]:
    events = load_events_from_file(path)
    filtered: list[WindowsLogEvent] = []
    for event in events:
        if only_injected:
            if event.label_is_injected:
                filtered.append(event)
            continue
        if not include_injected and event.label_is_injected:
            continue
        if not include_benign and event.label_is_attack is False:
            continue
        filtered.append(event)
    return filtered


def load_sample_dataset(
    *,
    include_injected: bool = True,
    include_benign: bool = True,
    only_injected: bool = False,
) -> list[WindowsLogEvent]:
    """Load the bundled Mordor-compatible Windows/Sysmon evaluation dataset."""
    return _filter_dataset(
        DEFAULT_DATASET_PATH,
        include_injected=include_injected,
        include_benign=include_benign,
        only_injected=only_injected,
    )


def load_windows_server_dataset(
    *,
    include_injected: bool = True,
    include_benign: bool = True,
    only_injected: bool = False,
) -> list[WindowsLogEvent]:
    """Load the bundled modern Windows Server (AD/IIS/RDP/WinRM) evaluation dataset."""
    return _filter_dataset(
        WINDOWS_SERVER_DATASET_PATH,
        include_injected=include_injected,
        include_benign=include_benign,
        only_injected=only_injected,
    )


def load_linux_server_dataset(
    *,
    include_injected: bool = True,
    include_benign: bool = True,
    only_injected: bool = False,
) -> list[WindowsLogEvent]:
    """Load the bundled Linux Server audit (auditd/sshd/sudo/systemd) evaluation dataset."""
    return _filter_dataset(
        LINUX_SERVER_DATASET_PATH,
        include_injected=include_injected,
        include_benign=include_benign,
        only_injected=only_injected,
    )
