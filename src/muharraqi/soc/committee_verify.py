"""Deterministic verification & forced-referral gate (Arm D: verify.py logic).

Enforces the exact 4 deterministic checks specified in Figure 2 and Section 3.1
of the revised LocalSOC proposal:
  1. Valid JSON schema (decision, technique_id, explanation, cited_event_ids).
  2. Selected technique_id is in the BM25 Top-5 candidate list (or NONE only for benign).
  3. Every cited event ID actually exists in the case's event IDs (no fabrication).
  4. Any benign decision cites >= 1 real supporting event ID from the case.

If ANY check fails, the proposed decision is overridden to ``REFER``
(``needs_investigation``) and sent safely to the human analyst queue.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from muharraqi.soc.models import TriageVerdict

__all__ = [
    "QUEUE_DECISIONS",
    "VerificationOutcome",
    "decision_from_verdict",
    "is_in_queue",
    "verify_triage_output",
]

QUEUE_DECISIONS: frozenset[str] = frozenset({"escalate", "refer"})


def decision_from_verdict(verdict: TriageVerdict | str) -> str:
    """Map internal TriageVerdict values to proposal decision labels."""
    val = str(verdict).strip().lower()
    if val in {"true_positive", "escalate", "malicious"}:
        return "escalate"
    if val in {"false_positive", "benign"}:
        return "benign"
    return "refer"


def is_in_queue(decision: str) -> bool:
    """Return True if the case reaches the analyst queue (escalate or refer)."""
    return decision.strip().lower() in QUEUE_DECISIONS


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    """Result of the 4-rule deterministic verification gate (Arm D)."""

    passed: bool
    original_decision: str
    final_decision: str  # "escalate" | "benign" | "refer"
    accepted_technique_id: str
    cited_event_ids: tuple[int, ...]
    valid_cited_event_ids: tuple[int, ...]
    invalid_cited_event_ids: tuple[int, ...]
    referral_reasons: tuple[str, ...]
    schema_valid: bool
    technique_in_candidates: bool
    all_citations_exist: bool
    benign_has_evidence: bool

    @property
    def evidence_validity_ratio(self) -> float | None:
        if not self.cited_event_ids:
            return None
        return len(self.valid_cited_event_ids) / len(self.cited_event_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "original_decision": self.original_decision,
            "final_decision": self.final_decision,
            "accepted_technique_id": self.accepted_technique_id,
            "cited_event_ids": list(self.cited_event_ids),
            "valid_cited_event_ids": list(self.valid_cited_event_ids),
            "invalid_cited_event_ids": list(self.invalid_cited_event_ids),
            "referral_reasons": list(self.referral_reasons),
            "schema_valid": self.schema_valid,
            "technique_in_candidates": self.technique_in_candidates,
            "all_citations_exist": self.all_citations_exist,
            "benign_has_evidence": self.benign_has_evidence,
        }


def verify_triage_output(
    payload: Mapping[str, Any] | None,
    *,
    candidate_technique_ids: Sequence[str],
    case_event_ids: Sequence[int],
) -> VerificationOutcome:
    """Run all 4 deterministic checks and force ``refer`` on any failure."""
    reasons: list[str] = []
    allowed_techs = {t.strip().upper() for t in candidate_technique_ids if str(t).strip()}
    real_eids = {int(e) for e in case_event_ids}

    # Check 1: Valid JSON schema
    if not isinstance(payload, Mapping):
        return VerificationOutcome(
            passed=False,
            original_decision="refer",
            final_decision="refer",
            accepted_technique_id="NONE",
            cited_event_ids=(),
            valid_cited_event_ids=(),
            invalid_cited_event_ids=(),
            referral_reasons=("invalid_json_schema",),
            schema_valid=False,
            technique_in_candidates=False,
            all_citations_exist=False,
            benign_has_evidence=False,
        )

    raw_dec = payload.get("decision", payload.get("verdict"))
    raw_tech = payload.get("technique_id")
    raw_exp = payload.get("explanation")
    raw_cited = payload.get("cited_event_ids", payload.get("event_ids"))

    schema_ok = (
        isinstance(raw_dec, str)
        and bool(raw_dec.strip())
        and isinstance(raw_tech, str)
        and bool(raw_tech.strip())
        and isinstance(raw_exp, str)
        and bool(raw_exp.strip())
        and isinstance(raw_cited, (list, tuple))
    )
    if not schema_ok:
        reasons.append("invalid_json_schema")

    orig_decision = decision_from_verdict(str(raw_dec or "refer"))
    tech_id = str(raw_tech or "NONE").strip().upper()

    # Parse cited event IDs safely
    cited: list[int] = []
    if isinstance(raw_cited, (list, tuple)):
        for item in raw_cited:
            try:
                cited.append(int(item))
            except (TypeError, ValueError):
                reasons.append("non_integer_event_id")
                cited.append(-1)

    valid_cited = tuple(e for e in cited if e in real_eids)
    invalid_cited = tuple(e for e in cited if e not in real_eids)

    # Check 2: Technique in BM25 Top-5 list (or NONE only for benign)
    if orig_decision == "benign":
        tech_ok = tech_id in {"NONE", *allowed_techs}
    else:
        tech_ok = tech_id in allowed_techs
    if not tech_ok:
        reasons.append("technique_not_in_top5_candidates")

    # Check 3: All cited event IDs exist in the case
    all_exist = len(invalid_cited) == 0
    if not all_exist:
        reasons.append("hallucinated_event_id")

    # Check 4: Benign claim must cite >= 1 real supporting event ID
    benign_ev_ok = True
    if orig_decision == "benign" and len(valid_cited) < 1:
        benign_ev_ok = False
        reasons.append("benign_missing_evidence_id")

    passed = schema_ok and tech_ok and all_exist and benign_ev_ok and not reasons
    final_decision = orig_decision if passed else "refer"
    accepted_tech = tech_id if tech_ok else "NONE"

    return VerificationOutcome(
        passed=passed,
        original_decision=orig_decision,
        final_decision=final_decision,
        accepted_technique_id=accepted_tech,
        cited_event_ids=tuple(cited),
        valid_cited_event_ids=valid_cited,
        invalid_cited_event_ids=invalid_cited,
        referral_reasons=tuple(dict.fromkeys(reasons)),
        schema_valid=schema_ok,
        technique_in_candidates=tech_ok,
        all_citations_exist=all_exist,
        benign_has_evidence=benign_ev_ok,
    )
