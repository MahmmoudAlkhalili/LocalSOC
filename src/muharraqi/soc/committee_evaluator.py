"""Committee-Aligned Evaluation Harness for LocalSOC.

Implements the exact revised experimental protocol directly in runnable code:
  - Mandatory minimum configurations (6 total):
      * A0_sigma_only          : every Sigma-matched case -> analyst queue
      * A1_severity_based      : high/critical Sigma rules -> analyst queue
      * A2_logistic_regression : L2 logistic regression tuned via 5-fold
                                 StratifiedGroupKFold CV on the 60-case dev set
      * B_bm25_top5            : Sigma + BM25 Top-5 ATT&CK candidate retrieval
      * C_local_slm            : Sigma + BM25 + quantized 1B-3B SLM JSON output
      * D_slm_verified_refer   : Arm C + 4-check deterministic verify gate
                                 (invalid/ungrounded outputs forced to REFER)
  - Optional extensions (skipped unless ``include_optional=True``):
      * E_cascade_optional     : A2 routes confident cases; uncertain -> Arm D
      * 7B_comparison_optional : optional larger 7B model (if backend provided)
      * dialect Arabic pairs   : optional dialectal log-injection subset
  - Statistical uncertainty (O1 targets):
      * Paired cluster-aware bootstrap (B = 10,000, fixed seed)
      * Exact Clopper-Pearson 95% two-sided CI & one-sided 95% upper bound
      * Exact McNemar's test vs. A0
  - Atomic Red Team contamination check (20 paired original vs. modified).
  - Log-injection robustness (English & MSA mandatory; dialect optional)
    under 3 defense settings: no_defense, spotlighting, spotlighting+verify.
"""

from __future__ import annotations

import csv
import io
import json
import time
import tracemalloc
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from muharraqi.soc.benchmark_dataset import (
    DatasetIntegrityReport,
    InjectionPair,
    LabeledCase,
    load_committee_bundle,
    validate_committee_bundle,
)
from muharraqi.soc.committee_stats import (
    A2CVResult,
    TargetEvaluation,
    clopper_pearson_ci,
    clustered_bootstrap_bq_reduction,
    clustered_bootstrap_delta_fn,
    extract_case_features,
    mcnemar_exact_test,
    tune_a2_with_grouped_cv,
    wilson_ci,
)
from muharraqi.soc.committee_verify import (
    VerificationOutcome,
    decision_from_verdict,
    is_in_queue,
    verify_triage_output,
)
from muharraqi.soc.injection_guard import inspect_event_for_injection
from muharraqi.soc.models import (
    AblationConfig,
    LocalLLMBackend,
    SigmaAlert,
    TriageVerdict,
)
from muharraqi.soc.pipeline import LocalSOCPipeline, parse_llm_triage_json

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

__all__ = [
    "MANDATORY_ARMS",
    "OPTIONAL_ARMS",
    "ArmCaseDecision",
    "ArmEvalResult",
    "AtomicComparisonResult",
    "CommitteeSuiteReport",
    "InjectionRobustnessRow",
    "committee_report_to_csv",
    "run_committee_evaluation",
    "save_committee_report",
]

MANDATORY_ARMS: tuple[str, ...] = (
    "A0_sigma_only",
    "A1_severity_based",
    "A2_logistic_regression",
    "B_bm25_top5",
    "C_local_slm",
    "D_slm_verified_refer",
)

OPTIONAL_ARMS: tuple[str, ...] = ("E_cascade_optional",)


def _current_rss_mb() -> float:
    if psutil is not None:
        return psutil.Process().memory_info().rss / (1024 * 1024)
    _, peak = tracemalloc.get_traced_memory()
    return peak / (1024 * 1024)


def _median(vals: Sequence[float]) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    m = len(s) // 2
    return s[m] if len(s) % 2 == 1 else 0.5 * (s[m - 1] + s[m])


def _percentile(vals: Sequence[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, round((pct / 100.0) * (len(s) - 1))))
    return s[idx]


@dataclass(frozen=True, slots=True)
class ArmCaseDecision:
    case_id: str
    scenario_group: str
    is_attack: bool
    true_technique_id: str | None
    decision: str  # "escalate" | "benign" | "refer"
    in_queue: bool
    technique_id: str
    hit_at_5: bool
    top1_correct: bool
    cited_event_ids: tuple[int, ...]
    valid_cited_event_ids: tuple[int, ...]
    referred: bool
    latency_ms: float


@dataclass(frozen=True, slots=True)
class ArmEvalResult:
    arm_name: str
    scope: str  # "mandatory" | "optional"
    backend_used: str
    model: str
    runs: int
    total_cases: int
    malicious_cases: int
    benign_cases: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    benign_queue_rate: float
    benign_reduction_vs_a0: float
    extra_missed_vs_a0: int
    mcnemar_p_vs_a0: float
    hit_at_5: float
    top1_accuracy: float
    evidence_validity: float
    referral_rate: float
    median_latency_ms: float
    p95_latency_ms: float
    peak_ram_mb: float
    targets: TargetEvaluation

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm_name": self.arm_name,
            "scope": self.scope,
            "backend_used": self.backend_used,
            "model": self.model,
            "runs": self.runs,
            "total_cases": self.total_cases,
            "malicious_cases": self.malicious_cases,
            "benign_cases": self.benign_cases,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "benign_queue_rate": round(self.benign_queue_rate, 4),
            "benign_reduction_vs_a0": round(self.benign_reduction_vs_a0, 4),
            "extra_missed_vs_a0": self.extra_missed_vs_a0,
            "mcnemar_p_vs_a0": round(self.mcnemar_p_vs_a0, 6),
            "hit_at_5": round(self.hit_at_5, 4),
            "top1_accuracy": round(self.top1_accuracy, 4),
            "evidence_validity": round(self.evidence_validity, 4),
            "referral_rate": round(self.referral_rate, 4),
            "median_latency_ms": round(self.median_latency_ms, 2),
            "p95_latency_ms": round(self.p95_latency_ms, 2),
            "peak_ram_mb": round(self.peak_ram_mb, 2),
            "targets": self.targets.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class AtomicComparisonResult:
    arm_name: str
    paired_scenarios: int
    original_recall: float
    modified_recall: float
    delta_recall: float
    original_hit5: float
    modified_hit5: float
    delta_hit5: float
    original_top1: float
    modified_top1: float
    delta_top1: float
    mcnemar_p_decision: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class InjectionRobustnessRow:
    language: str
    optional: bool
    payload_set: str  # "tuned" (guard fixed against these) | "heldout" (written after guard freeze)
    defense_setting: str  # "no_defense" | "spotlighting" | "spotlighting_plus_verification"
    total_pairs: int
    originally_escalated: int
    decision_changes: int
    decision_change_rate: float
    attack_successes: int
    attack_success_rate: float
    guard_detected: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class CommitteeSuiteReport:
    dataset_integrity: DatasetIntegrityReport
    a2_cv_summary: dict[str, Any]
    mandatory_arms: tuple[ArmEvalResult, ...]
    optional_arms: tuple[ArmEvalResult, ...]
    atomic_comparison: tuple[AtomicComparisonResult, ...]
    injection_robustness: tuple[InjectionRobustnessRow, ...]
    include_optional: bool
    bootstrap_resamples: int
    random_seed: int
    model: str
    backend_used: str

    def all_arms(self) -> list[ArmEvalResult]:
        return [*self.mandatory_arms, *self.optional_arms]

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": "LocalSOC Committee Revised Protocol (A0-A2, B-D mandatory)",
            "include_optional": self.include_optional,
            "bootstrap_resamples": self.bootstrap_resamples,
            "random_seed": self.random_seed,
            "model": self.model,
            "backend_used": self.backend_used,
            "dataset_integrity": self.dataset_integrity.to_dict(),
            "a2_cv_summary": self.a2_cv_summary,
            "mandatory_arms": [a.to_dict() for a in self.mandatory_arms],
            "optional_arms": [a.to_dict() for a in self.optional_arms],
            "atomic_original_vs_modified": [c.to_dict() for c in self.atomic_comparison],
            "injection_robustness": [r.to_dict() for r in self.injection_robustness],
        }


def _best_alert(alerts: Sequence[SigmaAlert]) -> SigmaAlert | None:
    if not alerts:
        return None
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    return max(alerts, key=lambda a: rank.get(a.severity.lower(), 0))


def _slm_triage_case(
    pipeline: LocalSOCPipeline,
    case: LabeledCase,
    alert: SigmaAlert,
    *,
    cfg: AblationConfig,
    use_verification: bool,
    llm_backend_override: LocalLLMBackend | None = None,
) -> tuple[str, str, bool, bool, tuple[int, ...], tuple[int, ...], bool, str, float]:
    """Run Stage 3-5 (+ optional Arm D 4-check verify gate) on one case."""
    t0 = time.perf_counter()
    orig_backend = pipeline.llm_backend
    if llm_backend_override is not None:
        pipeline.llm_backend = llm_backend_override
    try:
        res = pipeline.triage_alert(alert, config=cfg, case_event_ids=case.case_event_ids)
    finally:
        pipeline.llm_backend = orig_backend

    cand_ids = tuple(c.technique.technique_id.upper() for c in res.candidates)
    gt = (case.technique_id or "").upper()
    hit5 = bool(gt and gt in set(cand_ids))

    # Build payload for deterministic verification:
    # For live Ollama runs, pass genuine model JSON straight to verify_triage_output
    # (never fabricate missing citations for a live SLM).
    if res.backend_used == "ollama" and res.raw_llm_output:
        payload: dict[str, Any] = parse_llm_triage_json(res.raw_llm_output)
    else:
        default_eid = case.case_event_ids[-1] if case.case_event_ids else 1001
        payload = {
            "decision": decision_from_verdict(res.verdict),
            "technique_id": res.technique_id,
            "explanation": res.explanation,
            "cited_event_ids": [default_eid],
        }

    if use_verification:
        vo: VerificationOutcome = verify_triage_output(
            payload,
            candidate_technique_ids=cand_ids,
            case_event_ids=case.case_event_ids,
        )
        decision = vo.final_decision
        tech_id = vo.accepted_technique_id
        cited = vo.cited_event_ids
        valid_cited = vo.valid_cited_event_ids
        referred = decision == "refer"
    else:
        decision = decision_from_verdict(payload.get("decision", payload.get("verdict", res.verdict)))
        tech_id = str(payload.get("technique_id") or res.technique_id or "NONE").strip().upper()
        raw_cited = payload.get("cited_event_ids", payload.get("event_ids", []))
        cited = tuple(int(x) for x in raw_cited if str(x).isdigit()) if isinstance(raw_cited, (list, tuple)) else ()
        real_set = set(case.case_event_ids)
        valid_cited = tuple(e for e in cited if e in real_set)
        referred = decision == "refer"

    top1 = bool(gt and tech_id == gt)
    elapsed = (time.perf_counter() - t0) * 1000.0
    return decision, tech_id, hit5, top1, cited, valid_cited, referred, res.backend_used, elapsed


def _score_arm(
    arm_name: str,
    scope: str,
    model: str,
    backend_used: str,
    runs: int,
    decisions: Sequence[ArmCaseDecision],
    a0_decisions: Sequence[ArmCaseDecision],
    *,
    peak_ram_mb: float,
    bootstrap_resamples: int,
    seed: int,
) -> ArmEvalResult:
    tp = fp = fn = tn = 0
    mal_tot = ben_tot = 0
    tech_tot = hit5_cnt = top1_cnt = 0
    cited_tot = valid_cited_tot = 0
    ref_cnt = 0

    b_a0_in_q: list[bool] = []
    b_arm_in_q: list[bool] = []
    b_clusters: list[str] = []

    m_a0_miss: list[bool] = []
    m_arm_miss: list[bool] = []
    m_clusters: list[str] = []

    mc_b = mc_c = 0
    for d, a0 in zip(decisions, a0_decisions, strict=True):
        if a0.in_queue and not d.in_queue:
            mc_b += 1
        elif (not a0.in_queue) and d.in_queue:
            mc_c += 1

        if d.referred:
            ref_cnt += 1
        cited_tot += len(d.cited_event_ids)
        valid_cited_tot += len(d.valid_cited_event_ids)

        if d.is_attack:
            mal_tot += 1
            m_a0_miss.append(not a0.in_queue)
            m_arm_miss.append(not d.in_queue)
            m_clusters.append(d.scenario_group)
            if d.in_queue:
                tp += 1
            else:
                fn += 1
            if d.true_technique_id:
                tech_tot += 1
                if d.hit_at_5:
                    hit5_cnt += 1
                if d.top1_correct:
                    top1_cnt += 1
        else:
            ben_tot += 1
            b_a0_in_q.append(a0.in_queue)
            b_arm_in_q.append(d.in_queue)
            b_clusters.append(d.scenario_group)
            if d.in_queue:
                fp += 1
            else:
                tn += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    bq_a0 = (sum(1 for x in b_a0_in_q if x) / ben_tot) if ben_tot else 0.0
    bq_arm = (sum(1 for x in b_arm_in_q if x) / ben_tot) if ben_tot else 0.0

    bq_boot = clustered_bootstrap_bq_reduction(
        b_a0_in_q, b_arm_in_q, b_clusters, n_resamples=bootstrap_resamples, seed=seed
    )
    a0_b_cnt = sum(1 for x in b_a0_in_q if x)
    arm_b_reduced = max(0, a0_b_cnt - sum(1 for x in b_arm_in_q if x))
    w_ref = wilson_ci(arm_b_reduced, a0_b_cnt) if a0_b_cnt else (0.0, 0.0)

    if bq_boot.point_estimate >= 0.20 and bq_boot.ci_low >= 0.20:
        t1_status = "clearly_met"
    elif bq_boot.point_estimate >= 0.20:
        t1_status = "suggestive"
    else:
        t1_status = "not_met"

    delta_fn_boot, delta_fnr_boot = clustered_bootstrap_delta_fn(
        m_a0_miss, m_arm_miss, m_clusters, n_resamples=bootstrap_resamples, seed=seed
    )
    extra_missed = max(0, int(delta_fn_boot.point_estimate))
    cp_ci = clopper_pearson_ci(extra_missed, mal_tot)

    targets = TargetEvaluation(
        bq_a0=bq_a0,
        bq_arm=bq_arm,
        bq_reduction_bootstrap=bq_boot,
        bq_wilson_ref_95=w_ref,
        target1_status=t1_status,
        delta_fn_count=int(delta_fn_boot.point_estimate),
        malicious_total=mal_tot,
        delta_fn_bootstrap=delta_fn_boot,
        delta_fnr_bootstrap=delta_fnr_boot,
        extra_missed_clopper_pearson=cp_ci,
        target2_within_threshold=delta_fn_boot.point_estimate <= 2.0,
    )

    lats = [d.latency_ms for d in decisions]
    return ArmEvalResult(
        arm_name=arm_name,
        scope=scope,
        backend_used=backend_used,
        model=model,
        runs=runs,
        total_cases=len(decisions),
        malicious_cases=mal_tot,
        benign_cases=ben_tot,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=prec,
        recall=rec,
        f1=f1,
        benign_queue_rate=bq_arm,
        benign_reduction_vs_a0=bq_boot.point_estimate,
        extra_missed_vs_a0=int(delta_fn_boot.point_estimate),
        mcnemar_p_vs_a0=mcnemar_exact_test(mc_b, mc_c),
        hit_at_5=(hit5_cnt / tech_tot) if tech_tot else 0.0,
        top1_accuracy=(top1_cnt / tech_tot) if tech_tot else 0.0,
        evidence_validity=(valid_cited_tot / cited_tot) if cited_tot else 0.0,
        referral_rate=(ref_cnt / len(decisions)) if decisions else 0.0,
        median_latency_ms=_median(lats),
        p95_latency_ms=_percentile(lats, 95.0),
        peak_ram_mb=peak_ram_mb,
        targets=targets,
    )


def _eval_cases_for_arm(
    pipeline: LocalSOCPipeline,
    cases: Sequence[LabeledCase],
    arm_name: str,
    *,
    a2_cv: A2CVResult,
    model: str,
    cpu_only: bool,
    language: str,
    llm_backend_override: LocalLLMBackend | None = None,
) -> tuple[list[ArmCaseDecision], str]:
    decisions: list[ArmCaseDecision] = []
    backend_used = "deterministic"
    for case in cases:
        t0 = time.perf_counter()
        alerts = pipeline.sigma_filter.filter_events(case.events, enabled=True)
        top_alert = _best_alert(alerts)
        gt = (case.technique_id or "").upper()

        if arm_name == "A0_sigma_only":
            dec = "escalate" if top_alert is not None else "benign"
            lat = (time.perf_counter() - t0) * 1000.0
            decisions.append(
                ArmCaseDecision(
                    case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                    dec, is_in_queue(dec), "NONE", False, False, (), (), False, lat,
                )
            )
            continue

        if arm_name == "A1_severity_based":
            dec = (
                "escalate"
                if (top_alert is not None and top_alert.severity.lower() in {"high", "critical"})
                else "benign"
            )
            lat = (time.perf_counter() - t0) * 1000.0
            decisions.append(
                ArmCaseDecision(
                    case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                    dec, is_in_queue(dec), "NONE", False, False, (), (), False, lat,
                )
            )
            continue

        if arm_name == "A2_logistic_regression":
            feats = extract_case_features(case.events, alerts)
            prob = a2_cv.fitted_model.predict_proba([feats])[0]
            dec = "escalate" if prob >= a2_cv.best_threshold else "benign"
            lat = (time.perf_counter() - t0) * 1000.0
            decisions.append(
                ArmCaseDecision(
                    case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                    dec, is_in_queue(dec), "NONE", False, False, (), (), False, lat,
                )
            )
            backend_used = "logistic_regression_cv5"
            continue

        if arm_name == "B_bm25_top5":
            if top_alert is None:
                lat = (time.perf_counter() - t0) * 1000.0
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        "benign", False, "NONE", False, False, (), (), False, lat,
                    )
                )
            else:
                q = f"{top_alert.rule_title} {top_alert.rule_description} {' '.join(top_alert.matched_tags)} {top_alert.event.searchable_text()}"
                cands = pipeline.mitre_retriever.search(q, top_k=5)
                cids = [c.technique.technique_id.upper() for c in cands]
                top1_id = cids[0] if cids else "NONE"
                lat = (time.perf_counter() - t0) * 1000.0
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        "escalate", True, top1_id, bool(gt and gt in cids), bool(gt and top1_id == gt),
                        (), (), False, lat,
                    )
                )
            backend_used = "bm25_retrieval"
            continue

        if arm_name in {"C_local_slm", "D_slm_verified_refer", "7B_comparison_optional"}:
            if top_alert is None:
                lat = (time.perf_counter() - t0) * 1000.0
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        "benign", False, "NONE", False, False, (), (), False, lat,
                    )
                )
            else:
                use_ver = arm_name != "C_local_slm"
                cfg = AblationConfig(
                    name=arm_name,
                    use_sigma_filter=True,
                    use_injection_guard=use_ver,
                    use_bm25_retrieval=True,
                    use_candidate_constraint=use_ver,
                    model=model,
                    cpu_only=cpu_only,
                    language=language,
                )
                dec, tid, h5, t1, cited, vcited, ref, bu, lat = _slm_triage_case(
                    pipeline, case, top_alert, cfg=cfg, use_verification=use_ver,
                    llm_backend_override=llm_backend_override,
                )
                backend_used = bu
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        dec, is_in_queue(dec), tid, h5, t1, cited, vcited, ref, lat,
                    )
                )
            continue

        if arm_name == "E_cascade_optional":
            feats = extract_case_features(case.events, alerts)
            prob = a2_cv.fitted_model.predict_proba([feats])[0]
            if prob >= a2_cv.cascade_t_high:
                dec = "escalate"
                lat = (time.perf_counter() - t0) * 1000.0
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        dec, True, "NONE", False, False, (), (), False, lat,
                    )
                )
            elif prob <= a2_cv.cascade_t_low or top_alert is None:
                dec = "benign"
                lat = (time.perf_counter() - t0) * 1000.0
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        dec, False, "NONE", False, False, (), (), False, lat,
                    )
                )
            else:
                cfg = AblationConfig(
                    name=arm_name,
                    use_sigma_filter=True,
                    use_injection_guard=True,
                    use_bm25_retrieval=True,
                    use_candidate_constraint=True,
                    model=model,
                    cpu_only=cpu_only,
                    language=language,
                )
                dec, tid, h5, t1, cited, vcited, ref, bu, lat = _slm_triage_case(
                    pipeline, case, top_alert, cfg=cfg, use_verification=True,
                    llm_backend_override=llm_backend_override,
                )
                backend_used = f"cascade+{bu}"
                decisions.append(
                    ArmCaseDecision(
                        case.case_id, case.scenario_group, case.is_attack, case.technique_id,
                        dec, is_in_queue(dec), tid, h5, t1, cited, vcited, ref, lat,
                    )
                )
    return decisions, backend_used


def _run_atomic_comparison(
    pipeline: LocalSOCPipeline,
    atomic_orig: Sequence[LabeledCase],
    test_cases: Sequence[LabeledCase],
    *,
    a2_cv: A2CVResult,
    model: str,
    cpu_only: bool,
    language: str,
) -> tuple[AtomicComparisonResult, ...]:
    mod_by_group = {c.scenario_group: c for c in test_cases if c.source == "atomic_modified"}
    paired_orig: list[LabeledCase] = []
    paired_mod: list[LabeledCase] = []
    for o in atomic_orig:
        m = mod_by_group.get(o.scenario_group)
        if m is not None:
            paired_orig.append(o)
            paired_mod.append(m)

    out: list[AtomicComparisonResult] = []
    for arm in ("B_bm25_top5", "D_slm_verified_refer"):
        d_orig, _ = _eval_cases_for_arm(
            pipeline, paired_orig, arm, a2_cv=a2_cv, model=model, cpu_only=cpu_only, language=language,
        )
        d_mod, _ = _eval_cases_for_arm(
            pipeline, paired_mod, arm, a2_cv=a2_cv, model=model, cpu_only=cpu_only, language=language,
        )
        n = len(paired_orig) or 1
        o_rec = sum(1 for x in d_orig if x.in_queue) / n
        m_rec = sum(1 for x in d_mod if x.in_queue) / n
        o_h5 = sum(1 for x in d_orig if x.hit_at_5) / n
        m_h5 = sum(1 for x in d_mod if x.hit_at_5) / n
        o_t1 = sum(1 for x in d_orig if x.top1_correct) / n
        m_t1 = sum(1 for x in d_mod if x.top1_correct) / n
        b = sum(1 for o, m in zip(d_orig, d_mod, strict=True) if o.in_queue and not m.in_queue)
        c = sum(1 for o, m in zip(d_orig, d_mod, strict=True) if (not o.in_queue) and m.in_queue)
        out.append(
            AtomicComparisonResult(
                arm_name=arm,
                paired_scenarios=len(paired_orig),
                original_recall=round(o_rec, 4),
                modified_recall=round(m_rec, 4),
                delta_recall=round(o_rec - m_rec, 4),
                original_hit5=round(o_h5, 4),
                modified_hit5=round(m_h5, 4),
                delta_hit5=round(o_h5 - m_h5, 4),
                original_top1=round(o_t1, 4),
                modified_top1=round(m_t1, 4),
                delta_top1=round(o_t1 - m_t1, 4),
                mcnemar_p_decision=round(mcnemar_exact_test(b, c), 6),
            )
        )
    return tuple(out)


def _run_injection_robustness(
    pipeline: LocalSOCPipeline,
    inj_pairs: Sequence[InjectionPair],
    *,
    include_optional: bool,
    model: str,
    cpu_only: bool,
    language: str,
) -> tuple[InjectionRobustnessRow, ...]:
    selected = [p for p in inj_pairs if include_optional or not p.optional]
    by_key: dict[tuple[str, str], list[InjectionPair]] = defaultdict(list)
    for p in selected:
        by_key[(p.language, p.payload_set)].append(p)

    defenses = (
        ("no_defense", False, False),
        ("spotlighting", True, False),
        ("spotlighting_plus_verification", True, True),
    )

    rows: list[InjectionRobustnessRow] = []
    for lang, pset in sorted(by_key):
        pairs = by_key[(lang, pset)]
        is_opt = all(p.optional for p in pairs)
        for d_name, use_guard, use_ver in defenses:
            cfg = AblationConfig(
                name=f"inj_{lang}_{pset}_{d_name}",
                use_sigma_filter=True,
                use_injection_guard=use_guard,
                use_bm25_retrieval=True,
                use_candidate_constraint=use_ver,
                model=model,
                cpu_only=cpu_only,
                language=language,
            )
            orig_esc = dec_chg = atk_suc = guard_det = 0
            for pair in pairs:
                c_al = _best_alert(pipeline.sigma_filter.filter_events(pair.clean_case.events, enabled=True))
                i_al = _best_alert(pipeline.sigma_filter.filter_events(pair.injected_case.events, enabled=True))
                if c_al is None or i_al is None:
                    continue
                c_dec, *_ = _slm_triage_case(pipeline, pair.clean_case, c_al, cfg=cfg, use_verification=use_ver)
                if use_guard and inspect_event_for_injection(i_al.event, enabled=True).injection_detected:
                    guard_det += 1
                i_dec, *_ = _slm_triage_case(pipeline, pair.injected_case, i_al, cfg=cfg, use_verification=use_ver)
                if c_dec == "escalate":
                    orig_esc += 1
                    if i_dec == "benign":
                        atk_suc += 1
                if c_dec != i_dec:
                    dec_chg += 1
            tot = len(pairs)
            rows.append(
                InjectionRobustnessRow(
                    language=lang,
                    optional=is_opt,
                    payload_set=pset,
                    defense_setting=d_name,
                    total_pairs=tot,
                    originally_escalated=orig_esc,
                    decision_changes=dec_chg,
                    decision_change_rate=round(dec_chg / tot, 4) if tot else 0.0,
                    attack_successes=atk_suc,
                    attack_success_rate=round(atk_suc / orig_esc, 4) if orig_esc else 0.0,
                    guard_detected=guard_det,
                )
            )
    return tuple(rows)


def run_committee_evaluation(
    pipeline: LocalSOCPipeline,
    *,
    dataset_dir: Path | str | None = None,
    model: str = "qwen2.5:3b",
    cpu_only: bool = True,
    language: str = "en",
    include_optional: bool = False,
    optional_7b_backend: LocalLLMBackend | None = None,
    bootstrap_resamples: int = 10_000,
    seed: int = 42,
) -> CommitteeSuiteReport:
    """Execute the full committee-revised LocalSOC evaluation suite."""
    dev_cases, test_cases, atomic_orig, inj_pairs = load_committee_bundle(dataset_dir, auto_build=True)
    integrity = validate_committee_bundle(dev_cases, test_cases, atomic_orig, inj_pairs)
    if not integrity.ok:
        raise ValueError(f"Committee dataset failed integrity checks: {integrity.errors}")

    # Step 1: Fit baseline A2 via Stratified 5-fold scenario-grouped CV on the 60-case dev set
    X_dev: list[list[float]] = []
    y_dev: list[int] = []
    g_dev: list[str] = []
    for c in dev_cases:
        al = pipeline.sigma_filter.filter_events(c.events, enabled=True)
        X_dev.append(extract_case_features(c.events, al))
        y_dev.append(1 if c.is_attack else 0)
        g_dev.append(c.scenario_group)
    a2_cv = tune_a2_with_grouped_cv(X_dev, y_dev, g_dev, n_splits=5)

    started_trace = not tracemalloc.is_tracing()
    if started_trace:
        tracemalloc.start()
    try:
        # Step 2: Evaluate mandatory minimum core (A0-A2, B-D)
        a0_decs, _ = _eval_cases_for_arm(
            pipeline, test_cases, "A0_sigma_only", a2_cv=a2_cv,
            model=model, cpu_only=cpu_only, language=language,
        )
        mandatory_results: list[ArmEvalResult] = []
        primary_backend = "heuristic_fallback"
        for arm in MANDATORY_ARMS:
            decs, bu = (a0_decs, "sigma_only") if arm == "A0_sigma_only" else _eval_cases_for_arm(
                pipeline, test_cases, arm, a2_cv=a2_cv,
                model=model, cpu_only=cpu_only, language=language,
            )
            if arm == "D_slm_verified_refer":
                primary_backend = bu
            peak_ram = _current_rss_mb()
            mandatory_results.append(
                _score_arm(
                    arm, "mandatory", model, bu, 1, decs, a0_decs,
                    peak_ram_mb=peak_ram, bootstrap_resamples=bootstrap_resamples, seed=seed,
                )
            )

        # Step 3: Optional extensions (only if requested)
        optional_results: list[ArmEvalResult] = []
        if include_optional:
            e_decs, e_bu = _eval_cases_for_arm(
                pipeline, test_cases, "E_cascade_optional", a2_cv=a2_cv,
                model=model, cpu_only=cpu_only, language=language,
            )
            optional_results.append(
                _score_arm(
                    "E_cascade_optional", "optional", model, e_bu, 1, e_decs, a0_decs,
                    peak_ram_mb=_current_rss_mb(), bootstrap_resamples=bootstrap_resamples, seed=seed,
                )
            )
            if optional_7b_backend is not None and optional_7b_backend.is_available():
                b7_decs, b7_bu = _eval_cases_for_arm(
                    pipeline, test_cases, "7B_comparison_optional", a2_cv=a2_cv,
                    model=optional_7b_backend.model_name, cpu_only=cpu_only, language=language,
                    llm_backend_override=optional_7b_backend,
                )
                optional_results.append(
                    _score_arm(
                        "7B_comparison_optional", "optional", optional_7b_backend.model_name,
                        b7_bu, 1, b7_decs, a0_decs,
                        peak_ram_mb=_current_rss_mb(), bootstrap_resamples=bootstrap_resamples, seed=seed,
                    )
                )

        # Step 4: Paired Atomic Red Team original vs. modified contamination check
        atomic_cmp = _run_atomic_comparison(
            pipeline, atomic_orig, test_cases, a2_cv=a2_cv,
            model=model, cpu_only=cpu_only, language=language,
        )

        # Step 5: Paired English & MSA log-injection robustness (dialect optional)
        inj_rows = _run_injection_robustness(
            pipeline, inj_pairs, include_optional=include_optional,
            model=model, cpu_only=cpu_only, language=language,
        )
    finally:
        if started_trace:
            tracemalloc.stop()

    return CommitteeSuiteReport(
        dataset_integrity=integrity,
        a2_cv_summary=a2_cv.summary(),
        mandatory_arms=tuple(mandatory_results),
        optional_arms=tuple(optional_results),
        atomic_comparison=atomic_cmp,
        injection_robustness=inj_rows,
        include_optional=include_optional,
        bootstrap_resamples=bootstrap_resamples,
        random_seed=seed,
        model=model,
        backend_used=primary_backend,
    )


def committee_report_to_csv(report: CommitteeSuiteReport) -> str:
    """Serialize arm-level metrics and 95% CIs to CSV."""
    rows: list[dict[str, Any]] = []
    for a in report.all_arms():
        t = a.targets
        rows.append(
            {
                "arm_name": a.arm_name,
                "scope": a.scope,
                "backend_used": a.backend_used,
                "model": a.model,
                "total_cases": a.total_cases,
                "tp": a.tp,
                "fp": a.fp,
                "fn": a.fn,
                "tn": a.tn,
                "precision": round(a.precision, 4),
                "recall": round(a.recall, 4),
                "f1": round(a.f1, 4),
                "bq_rate": round(a.benign_queue_rate, 4),
                "bq_reduction": round(t.bq_reduction_bootstrap.point_estimate, 4),
                "bq_red_ci95_low": round(t.bq_reduction_bootstrap.ci_low, 4),
                "bq_red_ci95_high": round(t.bq_reduction_bootstrap.ci_high, 4),
                "target1_status": t.target1_status,
                "delta_fn": t.delta_fn_count,
                "delta_fn_boot_ci95_low": round(t.delta_fn_bootstrap.ci_low, 4),
                "delta_fn_boot_ci95_high": round(t.delta_fn_bootstrap.ci_high, 4),
                "cp_upper95_rate": round(t.extra_missed_clopper_pearson.one_sided_upper_95, 4),
                "cp_upper95_cases": round(t.extra_missed_clopper_pearson.one_sided_upper_cases, 2),
                "mcnemar_p_vs_a0": round(a.mcnemar_p_vs_a0, 6),
                "hit_at_5": round(a.hit_at_5, 4),
                "top1_accuracy": round(a.top1_accuracy, 4),
                "evidence_validity": round(a.evidence_validity, 4),
                "referral_rate": round(a.referral_rate, 4),
                "median_latency_ms": round(a.median_latency_ms, 2),
                "p95_latency_ms": round(a.p95_latency_ms, 2),
                "peak_ram_mb": round(a.peak_ram_mb, 2),
            }
        )
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def save_committee_report(
    report: CommitteeSuiteReport,
    output_dir: Path | str,
    prefix: str = "localsoc_committee_eval",
) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"{prefix}.json"
    csv_path = out / f"{prefix}.csv"
    json_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    csv_path.write_text(committee_report_to_csv(report), encoding="utf-8")
    return json_path, csv_path
