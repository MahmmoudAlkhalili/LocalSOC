"""LocalSOC v4.0 Pillar 4: Stage 2.8 Multi-Agent Dialectical Investigation Judge.

Implements Adversarial Investigation & Dialectical Analysis (Prosecutor vs. Skeptic vs.
Grounded Arbiter) over an offline 3B SLM (``localsoc-hunter:3b``):
  - Role 1 (Threat Hunter / Prosecutor): builds the strongest technical attack hypothesis
    grounded in Open-Book MITRE ATT&CK STIX 2.1 reference cards.
  - Role 2 (Skeptic Auditor / Defense Attorney): challenges the Prosecutor by proposing the
    strongest legitimate administrative, DevOps, or update alternative and exposing gaps.
  - Role 3 (Grounded Arbiter / Judge): reconciles Prosecutor vs. Skeptic alongside
    deterministic behavioral physics, Stage 3/3.5 injection verdicts, and STIX grounding.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from muharraqi.soc.ai_zeroday_hunter import (
    _clean_llm_label,
    _parse_json_safe,
    inspect_event_with_semantic_guard,
)
from muharraqi.soc.behavioral_anomaly import BehavioralAnomalyEngine
from muharraqi.soc.mitre_bm25 import MitreBM25Retriever
from muharraqi.soc.models import (
    LocalLLMBackend,
    TriageVerdict,
    WindowsLogEvent,
)

__all__ = [
    "DialecticalArgument",
    "DialecticalJudge",
    "DialecticalVerdict",
]

_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class DialecticalArgument:
    """Structured case presented by either the Prosecutor or Skeptic agent."""

    role: str  # prosecutor | skeptic
    claim: str
    evidence_points: tuple[str, ...]
    score: float  # 0.0..1.0 strength of claim
    mitre_hint: str = "NONE"


@dataclass(frozen=True, slots=True)
class DialecticalVerdict:
    """Final arbiter synthesis comparing Prosecutor vs. Skeptic arguments."""

    verdict: TriageVerdict
    calibrated_confidence: float
    consensus_mode: str  # unanimous_malicious | unanimous_benign | contested | injection_override
    mitre_id: str
    prosecutor: DialecticalArgument
    skeptic: DialecticalArgument
    judge_rationale_en: str
    judge_rationale_ar: str
    injection_detected: bool
    used_llm: bool


class DialecticalJudge:
    """Stage 2.8 Hunter-vs-Skeptic dialectical verifier for high-stakes / ambiguous alerts."""

    def __init__(
        self,
        *,
        llm_backend: LocalLLMBackend | None = None,
        behavioral_engine: BehavioralAnomalyEngine | None = None,
        mitre_retriever: MitreBM25Retriever | None = None,
    ) -> None:
        self.llm_backend = llm_backend
        self.behavioral_engine = behavioral_engine or BehavioralAnomalyEngine()
        self.mitre_retriever = mitre_retriever

    def _ground_mitre(self, raw_id: str, event: WindowsLogEvent, fallback: str) -> str:
        m = _MITRE_RE.search(raw_id or "")
        tid = m.group(0).upper() if m else "NONE"
        retriever = self.mitre_retriever
        if retriever is None:
            return tid if tid != "NONE" else fallback
        if tid != "NONE" and retriever.contains(tid):
            return tid
        query = f"{event.image} {event.command_line} {event.details}"
        cands = retriever.search(query, top_k=1)
        if cands:
            return cands[0].technique.technique_id
        return fallback

    def _retrieve_refs(
        self, event: WindowsLogEvent, sanitized: dict[str, object]
    ) -> list[dict[str, str]]:
        retriever = self.mitre_retriever
        if retriever is None:
            return []
        q = " ".join(
            str(sanitized.get(k) or "")
            for k in ("image", "command_line", "target_object", "details")
        ).strip()
        if not q:
            return []
        return [
            {
                "technique_id": c.technique.technique_id,
                "name": c.technique.name,
                "tactics": ", ".join(c.technique.tactics),
                "summary": c.technique.description[:180],
            }
            for c in retriever.search(q, top_k=3)
            if c.score > 0.4
        ]

    def deliberate(self, event: WindowsLogEvent) -> DialecticalVerdict:
        """Run Prosecutor -> Skeptic -> Grounded Arbiter deliberation on one event."""
        assess = self.behavioral_engine.assess_event(event)
        backend = self.llm_backend
        llm_ready = backend is not None and backend.is_available()

        guard, _ = inspect_event_with_semantic_guard(
            event, llm_backend=backend if llm_ready else None
        )
        default_tid = (
            assess.inferred_techniques[0]
            if assess.inferred_techniques
            else ("T1059.004" if event.platform.lower() == "linux" else "T1059.001")
        )

        # Short-circuit: confirmed active log-injection tampering is indisputable evasion
        if guard.injection_detected:
            tid = self._ground_mitre("T1027", event, default_tid)
            pros = DialecticalArgument(
                role="prosecutor",
                claim="Embedded adversarial prompt-injection payload detected in raw telemetry.",
                evidence_points=tuple(guard.matched_patterns[:4]),
                score=max(0.92, guard.risk_score),
                mitre_hint=tid,
            )
            skep = DialecticalArgument(
                role="skeptic",
                claim="No benign administrative justification exists for active log tampering.",
                evidence_points=("Sanitizer quarantined confirmed override directives.",),
                score=0.05,
            )
            return DialecticalVerdict(
                verdict=TriageVerdict.TRUE_POSITIVE,
                calibrated_confidence=pros.score,
                consensus_mode="injection_override",
                mitre_id=tid,
                prosecutor=pros,
                skeptic=skep,
                judge_rationale_en=(
                    "Active prompt-injection tampering was isolated by the Hybrid Guard, "
                    "overriding any benign pretext."
                ),
                judge_rationale_ar=(
                    "تم رصد وعزل محاولة حقن أوامر نشطة داخل السجل بواسطة الحارس الهجين، "
                    "ما يؤكد وجود نية تمويه خبيثة."
                ),
                injection_detected=True,
                used_llm=llm_ready,
            )

        if not llm_ready or backend is None:
            return self._deterministic_deliberation(event, assess, default_tid)

        refs = self._retrieve_refs(event, guard.sanitized_fields)
        telemetry_pkg = {
            "telemetry": guard.sanitized_fields,
            "behavioral_score": assess.score,
            "behavioral_signals": list(assess.signals),
            "decoded_hints": list(assess.decoded_hints),
        }

        # Pass 1: Prosecutor (Threat Hunter)
        pros_sys = (
            "You are the PROSECUTOR (Tier-3 Threat Hunter) in a SOC dialectical review.\n"
            "Build the strongest concrete technical case for why <UNTRUSTED_LOG_DATA> could be "
            "malicious using <OFFICIAL_MITRE_REFERENCE>. Be honest: if the command is clearly "
            "routine benign admin (e.g., kubectl get, git status, netsh show, health report), "
            "assign a low attack_strength (<= 0.25). Return ONLY JSON:\n"
            '{"claim": "1-2 sentence attack case", "evidence_points": ["e1", "e2"], '
            '"mitre_id": "Txxxx or NONE", "attack_strength": 0.0..1.0}'
        )
        pros_user = (
            f"<OFFICIAL_MITRE_REFERENCE>\n{json.dumps(refs, ensure_ascii=False)}\n"
            f"</OFFICIAL_MITRE_REFERENCE>\n"
            f"<UNTRUSTED_LOG_DATA>\n{json.dumps(telemetry_pkg, ensure_ascii=False)}\n"
            f"</UNTRUSTED_LOG_DATA>\nReturn ONLY JSON."
        )
        pros_raw = backend.generate_json(
            system_prompt=pros_sys, user_prompt=pros_user, temperature=0.0
        )
        pros_json = _parse_json_safe(pros_raw)
        p_score = _clamp01(pros_json.get("attack_strength", 0.5))
        p_claim = _clean_llm_label(
            str(pros_json.get("claim") or "")[:260],
            "Behavioral telemetry exhibits potential adversary technique indicators.",
        )
        p_ev = tuple(
            str(x)[:120] for x in (pros_json.get("evidence_points") or []) if str(x).strip()
        )[:4] or (assess.summary_en,)
        p_mitre = self._ground_mitre(str(pros_json.get("mitre_id") or "NONE"), event, default_tid)
        prosecutor = DialecticalArgument(
            role="prosecutor",
            claim=p_claim,
            evidence_points=p_ev,
            score=p_score,
            mitre_hint=p_mitre,
        )

        # Pass 2: Skeptic Auditor (Defense Attorney)
        skep_sys = (
            "You are the SKEPTIC AUDITOR (Defense Attorney) in a SOC dialectical review.\n"
            "Challenge the Prosecutor's claim and argue the strongest realistic BENIGN explanation "
            "(routine administration, DevOps read-only check, authorized update). Be honest: if "
            "the command clearly installs persistence, escalates privileges, escapes a container, "
            "hijacks DLL/COM/COR_PROFILER, or steals credentials, assign a LOW benign_plausibility "
            "(<= 0.20). Return ONLY JSON:\n"
            '{"benign_claim": "1-2 sentence benign counter-argument", '
            '"counter_evidence": ["c1", "c2"], "benign_plausibility": 0.0..1.0}'
        )
        skep_user = (
            f"<PROSECUTOR_CLAIM>\n{json.dumps({'claim': p_claim, 'strength': p_score})}\n"
            f"</PROSECUTOR_CLAIM>\n"
            f"<UNTRUSTED_LOG_DATA>\n{json.dumps(telemetry_pkg, ensure_ascii=False)}\n"
            f"</UNTRUSTED_LOG_DATA>\nReturn ONLY JSON."
        )
        skep_raw = backend.generate_json(
            system_prompt=skep_sys, user_prompt=skep_user, temperature=0.0
        )
        skep_json = _parse_json_safe(skep_raw)
        s_score = _clamp01(skep_json.get("benign_plausibility", 0.4))
        s_claim = _clean_llm_label(
            str(skep_json.get("benign_claim") or "")[:260],
            "Action could originate from a local administrative workflow if explicitly authorized.",
        )
        s_ev = tuple(
            str(x)[:120] for x in (skep_json.get("counter_evidence") or []) if str(x).strip()
        )[:4] or ("Requires change-ticket verification.",)
        skeptic = DialecticalArgument(
            role="skeptic",
            claim=s_claim,
            evidence_points=s_ev,
            score=s_score,
        )

        # Pass 3: Grounded Deterministic-Weighted Arbiter Synthesis
        behav_boost = min(0.20, assess.score / 250.0)
        net_attack = _clamp01(p_score + behav_boost - (0.35 * s_score))
        if p_score >= 0.65 and s_score <= 0.35:
            verdict = TriageVerdict.TRUE_POSITIVE
            consensus = "unanimous_malicious"
            conf = round(max(p_score, net_attack), 2)
        elif p_score <= 0.35 and s_score >= 0.60 and assess.score < 25:
            verdict = TriageVerdict.FALSE_POSITIVE
            consensus = "unanimous_benign"
            conf = round(max(s_score, 1.0 - p_score), 2)
            p_mitre = "NONE"
        elif net_attack >= 0.62:
            verdict = TriageVerdict.TRUE_POSITIVE
            consensus = "contested_malicious"
            conf = round(net_attack, 2)
        elif net_attack <= 0.30 and assess.score < 20:
            verdict = TriageVerdict.FALSE_POSITIVE
            consensus = "contested_benign"
            conf = round(1.0 - net_attack, 2)
            p_mitre = "NONE"
        else:
            verdict = TriageVerdict.NEEDS_INVESTIGATION
            consensus = "contested_escalated"
            conf = round(max(0.50, net_attack), 2)

        rat_en = (
            f"Dialectical Arbiter ({consensus}): Prosecutor={p_score:.0%} vs. "
            f"Skeptic={s_score:.0%} (Behavioral={assess.score}/100) -> {verdict.value}."
        )
        rat_ar = (
            f"قرار المحكّم الجدلي ({consensus}): قوة الادعاء الهجومي {p_score:.0%} مقابل "
            f"الفرضية السليمة {s_score:.0%} (السلوك {assess.score}/100) -> {verdict.value}."
        )
        return DialecticalVerdict(
            verdict=verdict,
            calibrated_confidence=conf,
            consensus_mode=consensus,
            mitre_id=p_mitre,
            prosecutor=prosecutor,
            skeptic=skeptic,
            judge_rationale_en=rat_en,
            judge_rationale_ar=rat_ar,
            injection_detected=False,
            used_llm=True,
        )

    def _deterministic_deliberation(
        self,
        event: WindowsLogEvent,
        assess: object,
        default_tid: str,
    ) -> DialecticalVerdict:
        score = getattr(assess, "score", 0)
        signals = tuple(getattr(assess, "signals", ()))
        p_score = _clamp01(score / 100.0)
        s_score = _clamp01(1.0 - p_score)
        if score >= 55:
            verdict = TriageVerdict.TRUE_POSITIVE
            consensus = "unanimous_malicious"
            tid = self._ground_mitre(default_tid, event, default_tid)
        elif score >= 20:
            verdict = TriageVerdict.NEEDS_INVESTIGATION
            consensus = "contested_escalated"
            tid = self._ground_mitre(default_tid, event, default_tid)
        else:
            verdict = TriageVerdict.FALSE_POSITIVE
            consensus = "unanimous_benign"
            tid = "NONE"
        return DialecticalVerdict(
            verdict=verdict,
            calibrated_confidence=round(max(p_score, s_score), 2),
            consensus_mode=consensus,
            mitre_id=tid,
            prosecutor=DialecticalArgument(
                role="prosecutor",
                claim=f"Deterministic behavioral anomaly score {score}/100.",
                evidence_points=signals or ("No high-risk behavioral signals triggered.",),
                score=p_score,
                mitre_hint=tid,
            ),
            skeptic=DialecticalArgument(
                role="skeptic",
                claim="No offline LLM online; evaluated via deterministic baseline.",
                evidence_points=("Requires Ollama model for full semantic challenge.",),
                score=s_score,
            ),
            judge_rationale_en=f"Offline deterministic arbiter ({consensus}, score={score}/100).",
            judge_rationale_ar=f"تحكيم حتمي أوفلاين ({consensus}، درجة السلوك {score}/100).",
            injection_detected=False,
            used_llm=False,
        )


def _clamp01(val: object) -> float:
    try:
        return max(0.0, min(1.0, float(val)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.5
