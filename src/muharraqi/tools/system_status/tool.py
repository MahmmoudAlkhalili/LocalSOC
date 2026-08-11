"""Report how the machine is doing.

This is the first tool for two reasons. It takes no parameters, which exercises
the empty-schema guard that protects the socket; and it degrades honestly -
without the optional telemetry package it reports what it *can* measure and
says plainly what it cannot, rather than inventing plausible numbers.
"""

from __future__ import annotations

import os
import platform
import shutil
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

try:  # Optional: real CPU and memory telemetry.
    import psutil
except ImportError:  # pragma: no cover - exercised by absence, not by tests
    psutil = None


def _cpu_and_memory() -> list[str]:
    """Live CPU and memory readings, or an honest note that they are absent."""
    if psutil is None:
        return [
            "CPU and memory load are unavailable "
            "(the optional 'telemetry' extra is not installed)"
        ]
    readings: list[str] = []
    # A short interval gives a real sample rather than the meaningless 0.0 that
    # a non-blocking first call returns.
    readings.append(f"CPU load {psutil.cpu_percent(interval=0.15):.0f} percent")
    memory = psutil.virtual_memory()
    readings.append(
        f"memory {memory.percent:.0f} percent used, "
        f"{memory.available / 1024 ** 3:.1f} gigabytes free"
    )
    return readings


def _disk() -> str:
    usage = shutil.disk_usage(os.path.abspath(os.sep))
    return f"disk {usage.free / 1024 ** 3:.0f} gigabytes free of {usage.total / 1024 ** 3:.0f}"


@tool(
    name="system_status",
    description=(
        "Report this computer's current health: CPU load, memory use, free disk "
        "space, and the operating system. Call this whenever the user asks how "
        "the machine, computer, or system is doing, or about performance."
    ),
    # No parameters. The declaration therefore omits the field entirely rather
    # than sending an empty object schema, which the realtime API rejects.
    parameters=None,
    timeout_seconds=10.0,
)
def system_status(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Answer 'how is the machine doing' in one speakable sentence."""
    parts = [f"{platform.system()} {platform.release()}", *_cpu_and_memory(), _disk()]
    cores = os.cpu_count()
    if cores:
        parts.append(f"{cores} logical cores")
    return ToolResult.ok(", ".join(parts) + ".")
