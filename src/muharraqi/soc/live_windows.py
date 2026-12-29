"""Live Windows Event Log collector for real-time local host monitoring.

Reads actual Windows Event Logs from the local machine using PowerShell
``Get-WinEvent`` (no third-party dependencies, 100% offline, strict channel
allowlist). Gracefully reports channels that require Administrator privileges
(such as ``Security``) or optional installations (such as ``Sysmon``).
"""

from __future__ import annotations

import json
import platform
import re
import socket
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from muharraqi.soc.models import WindowsLogEvent

__all__ = [
    "DEFAULT_LIVE_CHANNELS",
    "WINDOWS_SERVER_CHANNELS",
    "LiveLogSnapshot",
    "collect_live_windows_events",
]

DEFAULT_LIVE_CHANNELS: tuple[str, ...] = (
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Security",
    "System",
)

WINDOWS_SERVER_CHANNELS: tuple[str, ...] = (
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Directory Service",
    "DNS Server",
)

ALLOWED_LIVE_CHANNELS: frozenset[str] = frozenset(
    {
        *DEFAULT_LIVE_CHANNELS,
        *WINDOWS_SERVER_CHANNELS,
        "Application",
    }
)

_HOST_APP_RE = re.compile(r"HostApplication=(.+)", re.IGNORECASE)
_IMAGE_RE = re.compile(r"(?:Image|NewProcessName|Process Name)\s*[:=]\s*(.+)", re.IGNORECASE)
_CMD_RE = re.compile(r"(?:CommandLine|Process Command Line)\s*[:=]\s*(.+)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class LiveLogSnapshot:
    """Honest result of reading live Windows Workstation/Server Event Logs."""

    hostname: str
    channels_scanned: tuple[str, ...]
    channels_skipped: dict[str, str]
    events: tuple[WindowsLogEvent, ...]
    os_caption: str = ""
    is_windows_server: bool = False


_PS_SCRIPT = r"""
param([string]$ChannelsJson, [int]$MaxPerChannel)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$channels = $ChannelsJson | ConvertFrom-Json
$scanned = @()
$skipped = @{}
$events = @()
$osCaption = ""
try {
    $reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $prod = [string]$reg.ProductName
    $buildNum = 0
    if ($reg.CurrentBuildNumber) {
        [void][int]::TryParse([string]$reg.CurrentBuildNumber, [ref]$buildNum)
    }
    if ($buildNum -ge 22000 -and $prod -match '^Windows 10' -and $prod -notmatch 'Server') {
        $prod = $prod -replace '^Windows 10', 'Windows 11'
    }
    $osCaption = if ($buildNum -gt 0) { "$prod (Build $buildNum)" } else { $prod }
} catch {
    $osCaption = [System.Environment]::OSVersion.VersionString
}

foreach ($ch in $channels) {
    try {
        if ($ch -eq 'Windows PowerShell') {
            $fh = @{LogName=$ch; Id=400}
            $items = Get-WinEvent -FilterHashtable $fh -MaxEvents $MaxPerChannel -ErrorAction Stop
        } elseif ($ch -eq 'Microsoft-Windows-PowerShell/Operational') {
            $fh = @{LogName=$ch; Id=4104}
            $items = Get-WinEvent -FilterHashtable $fh -MaxEvents $MaxPerChannel -ErrorAction Stop
        } else {
            $items = Get-WinEvent -LogName $ch -MaxEvents $MaxPerChannel -ErrorAction Stop
        }
        $scanned += $ch
        foreach ($e in $items) {
            $msg = ""
            try { $msg = [string]$e.Message } catch { $msg = "" }
            if ($msg.Length -gt 2400) { $msg = $msg.Substring(0, 2400) }
            $ts = if ($e.TimeCreated) {
                $e.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            } else {
                "unknown"
            }
            $events += [PSCustomObject]@{
                EventID      = [int]$e.Id
                UtcTime      = $ts
                Channel      = [string]$e.LogName
                Hostname     = [string]$e.MachineName
                ProviderName = [string]$e.ProviderName
                Level        = [string]$e.LevelDisplayName
                Message      = $msg
            }
        }
    } catch {
        $reason = ($_.Exception.Message -split "`r?`n")[0]
        $skipped[$ch] = $reason
    }
}

[PSCustomObject]@{
    os_caption = $osCaption
    scanned    = $scanned
    skipped    = $skipped
    events     = $events
} | ConvertTo-Json -Depth 4 -Compress
"""


def _extract_command_and_image(channel: str, event_id: int, message: str) -> tuple[str, str]:
    """Pull process image and command line / script text out of Windows Event messages."""
    image = ""
    command_line = ""

    img_m = _IMAGE_RE.search(message)
    if img_m:
        image = img_m.group(1).strip()
    cmd_m = _CMD_RE.search(message)
    if cmd_m:
        command_line = cmd_m.group(1).strip()

    ch_low = channel.lower()
    if "powershell" in ch_low:
        image = image or "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        if not command_line:
            host_m = _HOST_APP_RE.search(message)
            if host_m:
                command_line = host_m.group(1).strip()
            elif event_id == 4104:
                # ScriptBlock logging puts the executed script inside Message.
                command_line = message.strip()[:1200]
    elif "defender" in ch_low:
        image = image or "MsMpEng.exe"
        command_line = command_line or message.strip()[:400]
    elif ch_low == "system" and event_id in {104, 7045}:
        command_line = command_line or message.strip()[:400]

    return image, command_line


def collect_live_windows_events(
    *,
    channels: Sequence[str] | None = None,
    include_server_channels: bool = True,
    max_per_channel: int = 25,
    timeout_seconds: float = 25.0,
) -> LiveLogSnapshot:
    """Collect recent real events from local Windows Workstation/Server Event Logs."""
    hostname = socket.gethostname()
    if platform.system() != "Windows":
        return LiveLogSnapshot(
            hostname=hostname,
            channels_scanned=(),
            channels_skipped={"platform": "Live Windows Event Logs require Windows."},
            events=(),
        )

    default_list = (
        [*DEFAULT_LIVE_CHANNELS, *WINDOWS_SERVER_CHANNELS]
        if include_server_channels
        else list(DEFAULT_LIVE_CHANNELS)
    )
    requested = list(channels) if channels else default_list
    validated = [ch for ch in requested if ch in ALLOWED_LIVE_CHANNELS]
    if not validated:
        validated = list(default_list)
    capped = max(1, min(100, int(max_per_channel)))

    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        f"& {{ {_PS_SCRIPT} }} -ChannelsJson '{json.dumps(validated)}' -MaxPerChannel {capped}",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=False,
    )
    stdout = proc.stdout.lstrip("\ufeff").strip()
    if not stdout:
        err = proc.stderr.strip() or f"PowerShell exited with code {proc.returncode}"
        return LiveLogSnapshot(
            hostname=hostname,
            channels_scanned=(),
            channels_skipped={"powershell": err[:200]},
            events=(),
        )

    try:
        parsed: dict[str, Any] = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return LiveLogSnapshot(
            hostname=hostname,
            channels_scanned=(),
            channels_skipped={"powershell_json": f"{exc}: {stdout[:160]}"},
            events=(),
        )
    raw_scanned = parsed.get("scanned", [])
    if isinstance(raw_scanned, str):
        raw_scanned = [raw_scanned]
    raw_skipped = parsed.get("skipped", {})
    raw_events = parsed.get("events", [])
    if isinstance(raw_events, dict):
        raw_events = [raw_events]

    events: list[WindowsLogEvent] = []
    for item in raw_events:
        if not isinstance(item, dict):
            continue
        channel = str(item.get("Channel") or "")
        event_id = int(item.get("EventID") or 0)
        msg = str(item.get("Message") or "")
        image, command_line = _extract_command_and_image(channel, event_id, msg)
        events.append(
            WindowsLogEvent(
                event_id=event_id,
                timestamp=str(item.get("UtcTime") or "unknown"),
                channel=channel,
                hostname=str(item.get("Hostname") or hostname),
                image=image,
                command_line=command_line,
                details=msg[:600],
                raw=item,
                scenario_name="live_windows_host",
            )
        )

    os_caption = str(parsed.get("os_caption") or platform.platform())
    is_server = "server" in os_caption.lower()
    return LiveLogSnapshot(
        hostname=hostname,
        channels_scanned=tuple(str(c) for c in raw_scanned),
        channels_skipped={str(k): str(v) for k, v in dict(raw_skipped).items()},
        events=tuple(events),
        os_caption=os_caption,
        is_windows_server=is_server,
    )
