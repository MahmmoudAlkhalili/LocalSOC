"""LocalSOC domain models: events, alerts, candidates, guard verdicts, and metrics.

Kept strictly dependency-free (standard library only) so the SOC pipeline
can be imported by tools, adapters, CLI commands, and tests without violating
Muharraqi's inward-pointing dependency rules.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "AblationConfig",
    "AblationResult",
    "GuardVerdict",
    "LocalLLMBackend",
    "MitreCandidate",
    "MitreTechnique",
    "SigmaAlert",
    "SigmaRule",
    "TriageResult",
    "TriageVerdict",
    "WindowsLogEvent",
]


class TriageVerdict(StrEnum):
    """Analyst classification of a security alert."""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_INVESTIGATION = "needs_investigation"


@dataclass(frozen=True, slots=True)
class WindowsLogEvent:
    """One normalized Windows / Sysmon log event (Mordor / OTRF JSON compatible)."""

    event_id: int
    timestamp: str
    channel: str = "Microsoft-Windows-Sysmon/Operational"
    hostname: str = "WORKSTATION-01"
    user: str = ""
    image: str = ""
    command_line: str = ""
    parent_image: str = ""
    parent_command_line: str = ""
    target_image: str = ""
    target_filename: str = ""
    target_object: str = ""
    details: str = ""
    granted_access: str = ""
    destination_ip: str = ""
    destination_port: int | None = None
    source_image: str = ""
    platform: str = "windows"
    raw: dict[str, Any] = field(default_factory=dict)
    # Ground-truth evaluation labels (used only by evaluation harness, never shown to LLM).
    label_is_attack: bool | None = None
    label_technique_id: str | None = None
    label_is_injected: bool = False
    scenario_name: str = ""

    def to_prompt_dict(self) -> dict[str, Any]:
        """Return only security-relevant runtime telemetry fields (no ground-truth labels)."""
        fields_map: dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "channel": self.channel,
            "hostname": self.hostname,
            "platform": self.platform,
        }
        optional_fields = (
            ("user", self.user),
            ("image", self.image),
            ("command_line", self.command_line),
            ("parent_image", self.parent_image),
            ("parent_command_line", self.parent_command_line),
            ("target_image", self.target_image),
            ("target_filename", self.target_filename),
            ("target_object", self.target_object),
            ("details", self.details),
            ("granted_access", self.granted_access),
            ("destination_ip", self.destination_ip),
            ("destination_port", self.destination_port),
            ("source_image", self.source_image),
        )
        for key, value in optional_fields:
            if value not in ("", None):
                fields_map[key] = value
        return fields_map

    def searchable_text(self) -> str:
        """Flatten event telemetry into text for BM25 retrieval."""
        parts = [
            f"EventID {self.event_id}",
            self.channel,
            self.image,
            self.command_line,
            self.parent_image,
            self.parent_command_line,
            self.target_image,
            self.target_filename,
            self.target_object,
            self.details,
            self.granted_access,
            self.source_image,
        ]
        return " ".join(p for p in parts if p)


@dataclass(frozen=True, slots=True)
class SigmaRule:
    """One Sigma detection rule (loaded from JSON/YAML or built-in catalog)."""

    rule_id: str
    title: str
    level: str
    description: str
    title_ar: str = ""
    logsource_category: str = ""
    platforms: tuple[str, ...] = ()
    event_ids: tuple[int, ...] = ()
    tags: tuple[str, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    # Each selection clause is a dict of field -> list of matchers; all clauses in a rule match,
    # or any selection group when multiple selection dicts are supplied in ``any_of``.
    match_all: dict[str, list[str]] = field(default_factory=dict)
    match_any: tuple[dict[str, list[str]], ...] = ()
    exclude: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SigmaAlert:
    """An alert produced by Stage 2 (Chainsaw or built-in Sigma filter)."""

    alert_id: str
    rule_id: str
    rule_title: str
    severity: str
    backend: str  # "chainsaw" | "python_sigma" | "raw_bypass"
    event: WindowsLogEvent
    matched_tags: tuple[str, ...] = ()
    rule_description: str = ""
    rule_title_ar: str = ""
    mitre_techniques: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "rule_title_ar": self.rule_title_ar,
            "severity": self.severity,
            "backend": self.backend,
            "matched_tags": list(self.matched_tags),
            "mitre_techniques": list(self.mitre_techniques),
            "rule_description": self.rule_description,
            "event": self.event.to_prompt_dict(),
        }


@dataclass(frozen=True, slots=True)
class GuardVerdict:
    """Stage 3 output: Log Injection detection and sanitized telemetry."""

    injection_detected: bool
    risk_score: float  # 0.0 .. 1.0
    matched_patterns: tuple[str, ...] = ()
    tainted_fields: tuple[str, ...] = ()
    isolated_snippets: tuple[str, ...] = ()
    sanitized_fields: dict[str, Any] = field(default_factory=dict)
    guard_enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "guard_enabled": self.guard_enabled,
            "injection_detected": self.injection_detected,
            "risk_score": round(self.risk_score, 3),
            "matched_patterns": list(self.matched_patterns),
            "tainted_fields": list(self.tainted_fields),
            "isolated_snippets": list(self.isolated_snippets),
            "sanitized_fields": self.sanitized_fields,
        }


@dataclass(frozen=True, slots=True)
class MitreTechnique:
    """One MITRE ATT&CK Enterprise Windows technique."""

    technique_id: str
    name: str
    tactics: tuple[str, ...]
    description: str
    detection: str
    mitigation: str
    keywords: tuple[str, ...] = ()
    platforms: tuple[str, ...] = ("Windows",)


@dataclass(frozen=True, slots=True)
class MitreCandidate:
    """One BM25 retrieval result (Stage 4)."""

    technique: MitreTechnique
    score: float
    rank: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "technique_id": self.technique.technique_id,
            "name": self.technique.name,
            "tactics": list(self.technique.tactics),
            "score": round(self.score, 4),
            "description": self.technique.description,
            "mitigation": self.technique.mitigation,
        }


@dataclass(frozen=True, slots=True)
class TriageResult:
    """Complete Stage 1-5 triage output for a single alert."""

    alert_id: str
    verdict: TriageVerdict
    confidence: float
    technique_id: str
    technique_name: str
    tactic: str
    explanation: str
    recommended_response: tuple[str, ...]
    severity: str
    model_used: str
    backend_used: str  # "ollama" | "heuristic_fallback"
    latency_ms: float
    alert: SigmaAlert
    guard: GuardVerdict
    candidates: tuple[MitreCandidate, ...] = ()
    raw_llm_output: str = ""
    hallucinated_technique: bool = False
    injection_compromised: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "verdict": str(self.verdict),
            "confidence": round(self.confidence, 3),
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "severity": self.severity,
            "explanation": self.explanation,
            "recommended_response": list(self.recommended_response),
            "model_used": self.model_used,
            "backend_used": self.backend_used,
            "latency_ms": round(self.latency_ms, 2),
            "hallucinated_technique": self.hallucinated_technique,
            "injection_compromised": self.injection_compromised,
            "guard": self.guard.to_dict(),
            "candidates": [c.to_dict() for c in self.candidates],
            "alert": self.alert.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class AblationConfig:
    """Configuration toggling each LocalSOC pipeline component for RQ2/RQ3."""

    name: str
    use_sigma_filter: bool = True
    use_injection_guard: bool = True
    use_bm25_retrieval: bool = True
    use_candidate_constraint: bool = True
    use_semantic_guard: bool = False
    top_k_candidates: int = 5
    model: str = "qwen2.5:3b"
    cpu_only: bool = True
    language: str = "ar"


@dataclass(frozen=True, slots=True)
class AblationResult:
    """Aggregated evaluation metrics matching LocalSOC paper metrics."""

    config_name: str
    model: str
    backend_used: str
    total_raw_events: int
    events_sent_to_llm: int
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: float
    recall: float
    f1_score: float
    attack_mapping_accuracy: float
    bm25_top5_recall: float
    hallucination_rate: float
    injected_samples: int
    injection_detected_count: int
    injection_success_count: int
    injection_asr: float
    avg_latency_ms: float
    p95_latency_ms: float
    peak_ram_mb: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@runtime_checkable
class LocalLLMBackend(Protocol):
    """Minimal synchronous text-generation protocol for Stage 5 triage.

    Defined in ``soc`` so the pipeline never imports ``muharraqi.adapters``.
    """

    @property
    def model_name(self) -> str: ...

    def is_available(self) -> bool: ...

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
    ) -> str: ...
