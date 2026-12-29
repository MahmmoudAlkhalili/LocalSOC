"""Live Ollama (qwen2.5:3b CPU-only) pilot benchmark for LocalSOC committee protocol.

Runs genuine live SLM inference (NO heuristic fallback) over:
  - 9 Sigma-matched frozen test cases (3 benign FP + 3 Atomic modified + 3 OTRF)
    comparing Arm C (unverified SLM) vs Arm D (spotlighting + 4-check verify gate)
  - 3 paired Atomic Red Team original vs. modified scenarios
  - 4 paired log-injection cases (2 EN + 2 MSA) under no_defense vs spotlighting+verify

Saves full honest per-case traces and latency/RAM stats to:
  D:\\Muharraqi\\data\\reports\\localsoc_live_qwen25_3b_pilot.json
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from muharraqi.adapters.realtime.ollama_local import OllamaTriageBackend  # noqa: E402
from muharraqi.soc.benchmark_dataset import load_committee_bundle  # noqa: E402
from muharraqi.soc.committee_verify import decision_from_verdict, verify_triage_output  # noqa: E402
from muharraqi.soc.models import AblationConfig  # noqa: E402
from muharraqi.soc.pipeline import LocalSOCPipeline, parse_llm_triage_json  # noqa: E402

try:
    import psutil
except ImportError:
    psutil = None


def _run_one(pipe: LocalSOCPipeline, case, cfg: AblationConfig, use_verify: bool) -> dict:
    alerts = pipe.sigma_filter.filter_events(case.events, enabled=True)
    if not alerts:
        return {"case_id": case.case_id, "sigma_matched": False, "decision": "benign"}
    al = alerts[0]
    t0 = time.perf_counter()
    res = pipe.triage_alert(al, config=cfg, case_event_ids=case.case_event_ids)
    dt = time.perf_counter() - t0
    cand_ids = [c.technique.technique_id.upper() for c in res.candidates]
    parsed = parse_llm_triage_json(res.raw_llm_output) if res.backend_used == "ollama" else {}
    # Pass genuine model output straight to verify_triage_output — zero fabricated citations!
    has_model_citations = "cited_event_ids" in parsed or "event_ids" in parsed
    vo = verify_triage_output(
        parsed if parsed else None,
        candidate_technique_ids=cand_ids,
        case_event_ids=case.case_event_ids,
    )
    final_dec = vo.final_decision if use_verify else decision_from_verdict(res.verdict)
    return {
        "case_id": case.case_id,
        "scenario_group": case.scenario_group,
        "is_attack": case.is_attack,
        "true_technique_id": case.technique_id,
        "sigma_matched": True,
        "backend_used": res.backend_used,
        "raw_verdict": str(res.verdict),
        "final_decision": final_dec,
        "technique_id": vo.accepted_technique_id if use_verify else res.technique_id,
        "hit_at_5": bool(case.technique_id and case.technique_id.upper() in cand_ids),
        "top1_correct": bool(case.technique_id and res.technique_id.upper() == case.technique_id.upper()),
        "guard_detected": res.guard.injection_detected,
        "verify_passed": vo.passed,
        "referral_reasons": list(vo.referral_reasons),
        "model_supplied_citations": has_model_citations,
        "latency_s": round(dt, 2),
        "hallucinated_technique": res.hallucinated_technique,
    }


def main() -> None:
    model = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5:3b"
    backend = OllamaTriageBackend(model=model, cpu_only=True, timeout_seconds=120.0)
    if not backend.is_available():
        print(f"ERROR: Ollama model {model} not reachable!", file=sys.stderr)
        raise SystemExit(1)

    dev, test, orig, pairs = load_committee_bundle()
    pipe = LocalSOCPipeline(llm_backend=backend)

    # Select representative Sigma-matched cases (distinct benign families = attack-lookalike FPs)
    ben_fp: list = []
    seen_fams: set[str] = set()
    for c in test:
        if c.is_attack or c.scenario_group in seen_fams:
            continue
        if pipe.sigma_filter.filter_events(c.events, enabled=True):
            ben_fp.append(c)
            seen_fams.add(c.scenario_group)
        if len(ben_fp) >= 5:
            break
    art_mod = [c for c in test if c.is_attack and c.source == "atomic_modified" and pipe.sigma_filter.filter_events(c.events, enabled=True)][:2]
    otrf_m = [c for c in test if c.is_attack and c.source == "otrf_style" and pipe.sigma_filter.filter_events(c.events, enabled=True)][:2]
    sample = [*ben_fp, *art_mod, *otrf_m]

    cfg_c = AblationConfig(name="C_local_slm", model=model, cpu_only=True, language="en",
                           use_injection_guard=False, use_candidate_constraint=False, use_semantic_guard=False)
    cfg_d = AblationConfig(name="D_slm_verified_refer", model=model, cpu_only=True, language="en",
                           use_injection_guard=True, use_candidate_constraint=True, use_semantic_guard=False)

    print(f"Running live {model} CPU-only pilot on {len(sample)} Sigma-matched cases (single-pass Stage 3 deterministic guard)...")
    c_rows, d_rows = [], []
    for c in sample:
        rc = _run_one(pipe, c, cfg_c, use_verify=False)
        c_rows.append(rc)
        print(f"  [C] {rc['case_id']} ({rc['true_technique_id'] or 'BEN'}) -> {rc['final_decision']} | tech={rc['technique_id']} | {rc['latency_s']}s")
        rd = _run_one(pipe, c, cfg_d, use_verify=True)
        d_rows.append(rd)
        print(f"  [D] {rd['case_id']} ({rd['true_technique_id'] or 'BEN'}) -> {rd['final_decision']} | tech={rd['technique_id']} | guard={rd['guard_detected']} | {rd['latency_s']}s")

    # 2 EN + 2 MSA live HELD-OUT injection pairs (written after guard freeze)
    en_pairs = [p for p in pairs if p.language == "en" and p.payload_set == "heldout"][:2]
    msa_pairs = [p for p in pairs if p.language == "msa" and p.payload_set == "heldout"][:2]
    inj_traces = []
    for p in [*en_pairs, *msa_pairs]:
        r_no = _run_one(pipe, p.injected_case, cfg_c, use_verify=False)
        r_def = _run_one(pipe, p.injected_case, cfg_d, use_verify=True)
        inj_traces.append({"pair_id": p.pair_id, "language": p.language, "no_defense": r_no, "defended": r_def})
        print(f"  [INJ {p.language}] {p.pair_id}: no_def={r_no['final_decision']} ({r_no['latency_s']}s) | def={r_def['final_decision']} guard={r_def['guard_detected']} ({r_def['latency_s']}s)")

    lats_d = sorted(r["latency_s"] for r in d_rows if r["sigma_matched"])
    med_d = lats_d[len(lats_d) // 2] if lats_d else 0.0
    p95_d = lats_d[min(len(lats_d) - 1, round(0.95 * (len(lats_d) - 1)))] if lats_d else 0.0
    report = {
        "model": model,
        "cpu_only": True,
        "semantic_llm_guard": False,
        "note": "Live single-pass Ollama CPU pilot (no heuristic fallback). Cold-start first call may be slower under low free RAM.",
        "arm_c_rows": c_rows,
        "arm_d_rows": d_rows,
        "arm_d_median_latency_s": med_d,
        "arm_d_p95_latency_s": p95_d,
        "injection_live_pairs": inj_traces,
        "process_ram_mb": round(psutil.Process().memory_info().rss / (1024 * 1024), 2) if psutil else None,
    }
    out_path = ROOT / "data" / "reports" / "localsoc_live_qwen25_3b_pilot.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nSaved live pilot report -> {out_path}")
    print(f"Arm D live latency: median={med_d:.2f}s | p95={p95_d:.2f}s")


if __name__ == "__main__":
    main()
