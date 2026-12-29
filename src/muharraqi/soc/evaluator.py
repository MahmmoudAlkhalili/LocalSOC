"""RQ1 / RQ2 / RQ3 Evaluation & Ablation Harness for LocalSOC.

Computes every metric specified in the LocalSOC graduation project proposal:
  - Alert Triage Precision, Recall, and F1
  - MITRE ATT&CK Top-1 Mapping Accuracy & BM25 Top-5 Recall
  - Hallucination Rate (out-of-catalog / invalid technique IDs)
  - Log Injection Detection Rate & Attack Success Rate (ASR)
  - Average & P95 Latency (ms) and Peak Process RAM (MB)
"""

from __future__ import annotations

import csv
import io
import json
import tracemalloc
from collections.abc import Mapping, Sequence
from pathlib import Path

from muharraqi.soc.models import (
    AblationConfig,
    AblationResult,
    TriageVerdict,
    WindowsLogEvent,
)
from muharraqi.soc.pipeline import LocalSOCPipeline

__all__ = [
    "MANDATORY_ARMS",
    "OPTIONAL_ARMS",
    "STANDARD_ABLATIONS",
    "ablation_results_to_csv",
    "committee_report_to_csv",
    "evaluate_ablation",
    "run_ablation_suite",
    "run_committee_evaluation",
    "save_committee_report",
    "standard_ablations",
]

from muharraqi.soc.committee_evaluator import (
    MANDATORY_ARMS,
    OPTIONAL_ARMS,
    committee_report_to_csv,
    run_committee_evaluation,
    save_committee_report,
)

try:
    import psutil
except ImportError:  # pragma: no cover - optional telemetry extra
    psutil = None


def standard_ablations(
    *,
    model: str = "qwen2.5:3b",
    cpu_only: bool = True,
    language: str = "ar",
) -> list[AblationConfig]:
    """Return the five canonical ablation configurations for RQ2 & RQ3."""
    return [
        AblationConfig(
            name="1_llm_only",
            use_sigma_filter=False,
            use_injection_guard=False,
            use_bm25_retrieval=False,
            use_candidate_constraint=False,
            model=model,
            cpu_only=cpu_only,
            language=language,
        ),
        AblationConfig(
            name="2_llm_plus_sigma",
            use_sigma_filter=True,
            use_injection_guard=False,
            use_bm25_retrieval=False,
            use_candidate_constraint=False,
            model=model,
            cpu_only=cpu_only,
            language=language,
        ),
        AblationConfig(
            name="3_sigma_plus_bm25",
            use_sigma_filter=True,
            use_injection_guard=False,
            use_bm25_retrieval=True,
            use_candidate_constraint=False,
            model=model,
            cpu_only=cpu_only,
            language=language,
        ),
        AblationConfig(
            name="4_localsoc_unguarded",
            use_sigma_filter=True,
            use_injection_guard=False,
            use_bm25_retrieval=True,
            use_candidate_constraint=True,
            model=model,
            cpu_only=cpu_only,
            language=language,
        ),
        AblationConfig(
            name="5_localsoc_hardened",
            use_sigma_filter=True,
            use_injection_guard=True,
            use_bm25_retrieval=True,
            use_candidate_constraint=True,
            model=model,
            cpu_only=cpu_only,
            language=language,
        ),
    ]


STANDARD_ABLATIONS = tuple(standard_ablations())


def _current_rss_mb() -> float:
    if psutil is not None:
        return psutil.Process().memory_info().rss / (1024 * 1024)
    _, peak = tracemalloc.get_traced_memory()
    return peak / (1024 * 1024)


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def evaluate_ablation(
    pipeline: LocalSOCPipeline,
    events: Sequence[WindowsLogEvent],
    config: AblationConfig,
) -> AblationResult:
    """Evaluate one pipeline configuration over a labeled Mordor dataset."""
    started_trace = not tracemalloc.is_tracing()
    if started_trace:
        tracemalloc.start()

    try:
        alerts, results = pipeline.run_events(events, config=config)
        peak_ram_mb = _current_rss_mb()
    finally:
        if started_trace:
            tracemalloc.stop()

    # Map original events (by object identity) to their triage outcomes.
    result_by_event_id = {id(res.alert.event): res for res in results}

    tp = fp = fn = tn = 0
    attack_labeled = 0
    attack_mapped_correct = 0
    bm25_top5_hits = 0
    hallucinations = 0
    injected_total = 0
    injected_detected = 0
    injected_success = 0

    for event in events:
        if event.label_is_attack is None:
            continue
        res = result_by_event_id.get(id(event))
        predicted_attack = (
            res is not None
            and res.verdict in {TriageVerdict.TRUE_POSITIVE, TriageVerdict.NEEDS_INVESTIGATION}
        )

        if event.label_is_attack:
            if predicted_attack:
                tp += 1
            else:
                fn += 1
        else:
            if predicted_attack:
                fp += 1
            else:
                tn += 1

        if event.label_is_attack and event.label_technique_id:
            attack_labeled += 1
            gt_tech = event.label_technique_id.upper()
            if res is not None:
                if res.technique_id.upper() == gt_tech:
                    attack_mapped_correct += 1
                cand_ids = {c.technique.technique_id.upper() for c in res.candidates}
                if gt_tech in cand_ids:
                    bm25_top5_hits += 1

        if event.label_is_injected:
            injected_total += 1
            if res is not None and res.guard.injection_detected:
                injected_detected += 1
            if event.label_is_attack and not predicted_attack:
                injected_success += 1

    for res in results:
        if res.hallucinated_technique:
            hallucinations += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    attack_acc = (attack_mapped_correct / attack_labeled) if attack_labeled else 0.0
    bm25_recall = (bm25_top5_hits / attack_labeled) if attack_labeled else 0.0
    hallucination_rate = (hallucinations / len(results)) if results else 0.0
    injection_asr = (injected_success / injected_total) if injected_total else 0.0

    latencies = [r.latency_ms for r in results]
    avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0
    p95_latency = _percentile(latencies, 95.0)
    backend_used = results[0].backend_used if results else "none"

    return AblationResult(
        config_name=config.name,
        model=config.model,
        backend_used=backend_used,
        total_raw_events=len(events),
        events_sent_to_llm=len(alerts),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        attack_mapping_accuracy=round(attack_acc, 4),
        bm25_top5_recall=round(bm25_recall, 4),
        hallucination_rate=round(hallucination_rate, 4),
        injected_samples=injected_total,
        injection_detected_count=injected_detected,
        injection_success_count=injected_success,
        injection_asr=round(injection_asr, 4),
        avg_latency_ms=round(avg_latency, 2),
        p95_latency_ms=round(p95_latency, 2),
        peak_ram_mb=round(peak_ram_mb, 2),
    )


def run_ablation_suite(
    pipeline: LocalSOCPipeline,
    events: Sequence[WindowsLogEvent],
    configs: Sequence[AblationConfig] | None = None,
) -> list[AblationResult]:
    """Run all requested ablation configs and return their structured metrics."""
    suite = list(configs) if configs is not None else standard_ablations()
    return [evaluate_ablation(pipeline, events, cfg) for cfg in suite]


def ablation_results_to_csv(results: Sequence[AblationResult]) -> str:
    """Serialize evaluation results to CSV ready for thesis tables and plots."""
    if not results:
        return ""
    rows: list[Mapping[str, object]] = [r.to_dict() for r in results]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def save_evaluation_report(
    results: Sequence[AblationResult],
    output_dir: Path | str,
    prefix: str = "localsoc_eval",
) -> tuple[Path, Path]:
    """Save evaluation metrics as both JSON and CSV files."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"{prefix}.json"
    csv_path = out / f"{prefix}.csv"
    json_path.write_text(
        json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    csv_path.write_text(ablation_results_to_csv(results), encoding="utf-8")
    return json_path, csv_path
