"""Self-Evolving Sigma Rule Auto-Drafter (LocalSOC v2 Brain).

When Stage 2.5 (Zero-Signature Behavioral Engine) or Stage 2.6 (Kill-Chain Correlator)
catches a never-before-seen attack, this module synthesizes a clean, reviewable bilingual
Sigma JSON rule draft matching LocalSOC's exact rule schema so an analyst can inspect
and promote it into permanent instant detection.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from muharraqi.soc.behavioral_anomaly import BehavioralAssessment
from muharraqi.soc.models import WindowsLogEvent

__all__ = ["draft_sigma_rule", "draft_sigma_rule_json"]

_STOP_TOKENS = frozenset(
    {
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "bash",
        "sh",
        "python",
        "python3",
        "the",
        "and",
        "for",
        "http",
        "https",
        "windows",
        "system32",
        "users",
        "temp",
    }
)


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].strip("\"' ")


def _extract_stable_indicators(command_line: str) -> list[str]:
    """Extract reusable command-line flags/tokens while ignoring volatile IPs/hashes."""
    if not command_line:
        return []
    indicators: list[str] = []
    # Capture meaningful flags (e.g. --headless, --silent, -enc, /create, --token)
    for flag in re.findall(r"(?:--[a-z][a-z0-9_-]{2,}|/[a-z]{3,12}\b)", command_line, re.I):
        low = flag.lower()
        if low not in indicators:
            indicators.append(low)
    # Capture non-volatile distinctive keywords (length 5..28, not hex/base64 blobs)
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9_.:-]{4,28}", command_line):
        low = tok.lower()
        if low in _STOP_TOKENS or low in indicators:
            continue
        if re.fullmatch(r"[0-9a-f]{12,}", low):
            continue
        indicators.append(low)
        if len(indicators) >= 4:
            break
    return indicators[:4]


def draft_sigma_rule(
    event: WindowsLogEvent,
    *,
    assessment: BehavioralAssessment | None = None,
    technique_id: str | None = None,
) -> dict[str, Any]:
    """Synthesize a bilingual Sigma JSON rule draft for analyst review."""
    plat = (event.platform or "windows").lower()
    child = _basename(event.image) or "unknown_binary"
    parent = _basename(event.parent_image)
    sig_seed = f"{plat}|{child}|{parent}|{event.command_line[:80]}"
    short_hash = hashlib.sha256(sig_seed.encode("utf-8")).hexdigest()[:8]
    inferred_tid = (
        assessment.inferred_techniques[0]
        if assessment and assessment.inferred_techniques
        else ""
    )
    tid = technique_id or inferred_tid or ("T1059.004" if plat == "linux" else "T1059.001")
    level = assessment.severity if assessment else "high"
    if level == "low":
        level = "medium"

    indicators = _extract_stable_indicators(event.command_line or event.details)
    match_all: dict[str, list[str]] = {}
    if child and child != "unknown_binary":
        sep = "/" if plat == "linux" else "\\"
        match_all["image|endswith"] = [f"{sep}{child.lower()}"]
    if parent:
        sep = "/" if plat == "linux" else "\\"
        match_all["parent_image|endswith"] = [f"{sep}{parent.lower()}"]

    match_any: list[dict[str, list[str]]] = []
    if indicators:
        match_any.append({"command_line|contains": indicators})
    elif event.details:
        match_any.append({"details|contains": [event.details[:40].lower()]})

    signals_txt = (
        ", ".join(assessment.signals[:3])
        if assessment and assessment.signals
        else "behavioral_anomaly"
    )
    rule: dict[str, Any] = {
        "rule_id": f"sigma-autodraft-{plat}-{short_hash}",
        "title": f"[Auto-Draft] Suspicious {child} Behavioral Execution ({tid})",
        "title_ar": f"[مسودة تلقائية] سلوك مشبوه للعملية {child} ({tid})",
        "level": level,
        "description": (
            f"Auto-drafted by LocalSOC v2 from Zero-Signature behavioral detection "
            f"(signals: {signals_txt}). Review before deploying to production."
        ),
        "logsource_category": "process_creation",
        "platforms": [plat],
        "event_ids": [event.event_id] if event.event_id else [],
        "tags": [f"attack.{tid.lower()}", "localsoc.autodraft"],
        "mitre_techniques": [tid],
    }
    if match_all:
        rule["match_all"] = match_all
    if match_any:
        rule["match_any"] = match_any
    return rule


def draft_sigma_rule_json(
    event: WindowsLogEvent,
    *,
    assessment: BehavioralAssessment | None = None,
    technique_id: str | None = None,
) -> str:
    """Return formatted JSON text for the drafted Sigma rule."""
    return json.dumps(
        draft_sigma_rule(event, assessment=assessment, technique_id=technique_id),
        ensure_ascii=False,
        indent=2,
    )
