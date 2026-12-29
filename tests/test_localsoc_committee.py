"""Tests verifying all committee-revised LocalSOC requirements in code."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from muharraqi.soc.benchmark_dataset import (
    BENIGN_CATEGORIES,
    load_committee_bundle,
    validate_committee_bundle,
)
from muharraqi.soc.committee_evaluator import (
    MANDATORY_ARMS,
    committee_report_to_csv,
    run_committee_evaluation,
    save_committee_report,
)
from muharraqi.soc.committee_stats import (
    clopper_pearson_ci,
    clustered_bootstrap_bq_reduction,
    clustered_bootstrap_delta_fn,
    mcnemar_exact_test,
    stratified_group_kfold_splits,
    tune_a2_with_grouped_cv,
    wilson_ci,
)
from muharraqi.soc.committee_verify import verify_triage_output
from muharraqi.soc.pipeline import LocalSOCPipeline


def test_clopper_pearson_matches_exact_scipy_values() -> None:
    c0 = clopper_pearson_ci(0, 60)
    assert math.isclose(c0.ci_low, 0.0, abs_tol=1e-6)
    assert math.isclose(c0.ci_high, 0.0596, abs_tol=5e-4)
    assert math.isclose(c0.one_sided_upper_95, 0.0487, abs_tol=5e-4)
    assert math.isclose(c0.one_sided_upper_cases, 2.92, abs_tol=0.05)

    c1 = clopper_pearson_ci(1, 60)
    assert math.isclose(c1.ci_low, 0.0004, abs_tol=5e-4)
    assert math.isclose(c1.ci_high, 0.0894, abs_tol=5e-4)
    assert math.isclose(c1.one_sided_upper_95, 0.0766, abs_tol=5e-4)

    c2 = clopper_pearson_ci(2, 60)
    assert math.isclose(c2.ci_low, 0.0041, abs_tol=5e-4)
    assert math.isclose(c2.ci_high, 0.1153, abs_tol=5e-4)
    assert math.isclose(c2.one_sided_upper_95, 0.1012, abs_tol=5e-4)
    assert math.isclose(c2.one_sided_upper_cases, 6.07, abs_tol=0.05)


def test_wilson_and_mcnemar_exact() -> None:
    lo, hi = wilson_ci(12, 60)
    assert math.isclose(lo, 0.118, abs_tol=2e-3)
    assert math.isclose(hi, 0.318, abs_tol=2e-3)
    # 0 vs 0 discordant -> p = 1.0
    assert math.isclose(mcnemar_exact_test(0, 0), 1.0, abs_tol=1e-9)
    # 12 vs 0 discordant -> 2 * (0.5 ** 12) = 0.000488...
    assert math.isclose(mcnemar_exact_test(12, 0), 2 * (0.5**12), abs_tol=1e-6)


def test_clustered_bootstrap_is_reproducible() -> None:
    a0 = [True] * 12
    arm = [True, False, False] * 4
    clusters = [f"c{i // 3}" for i in range(12)]
    r1 = clustered_bootstrap_bq_reduction(a0, arm, clusters, n_resamples=1000, seed=42)
    r2 = clustered_bootstrap_bq_reduction(a0, arm, clusters, n_resamples=1000, seed=42)
    assert r1 == r2
    assert math.isclose(r1.point_estimate, 8 / 12, abs_tol=1e-6)
    assert r1.n_clusters == 4

    fn_b, fnr_b = clustered_bootstrap_delta_fn(
        [False] * 12, [False] * 12, clusters, n_resamples=500, seed=42
    )
    assert fn_b.point_estimate == 0.0
    assert fnr_b.ci_high == 0.0


def test_stratified_group_kfold_has_zero_group_leakage() -> None:
    y = [1] * 30 + [0] * 30
    groups = [f"m_{i // 2}" for i in range(30)] + [f"b_{i // 3}" for i in range(30)]
    splits = stratified_group_kfold_splits(y, groups, n_splits=5)
    assert len(splits) == 5
    seen_val: list[int] = []
    for tr, va in splits:
        g_tr = {groups[i] for i in tr}
        g_va = {groups[i] for i in va}
        assert not (g_tr & g_va), "Group leakage across folds!"
        seen_val.extend(va)
    assert sorted(seen_val) == list(range(60))


def test_a2_grouped_cv_tunes_and_separates_synthetic_data() -> None:
    X = [[1.0, 0.9]] * 15 + [[0.1, 0.05]] * 15
    y = [1] * 15 + [0] * 15
    groups = [f"m_{i // 3}" for i in range(15)] + [f"b_{i // 3}" for i in range(15)]
    res = tune_a2_with_grouped_cv(X, y, groups, n_splits=5)
    assert res.cv_oof_f1 >= 0.95
    assert res.cv_oof_fn == 0


def test_verify_triage_output_enforces_all_four_checks() -> None:
    cands = ["T1059.001", "T1105", "T1053.005", "T1003.001", "T1490"]
    eids = [1001, 1002]

    # 1. Passing benign decision with valid event ID
    ok_b = verify_triage_output(
        {"decision": "benign", "technique_id": "NONE", "explanation": "Signed job", "cited_event_ids": [1001]},
        candidate_technique_ids=cands,
        case_event_ids=eids,
    )
    assert ok_b.passed and ok_b.final_decision == "benign"

    # 2. Invalid schema -> forced REFER
    bad_schema = verify_triage_output({"decision": "benign"}, candidate_technique_ids=cands, case_event_ids=eids)
    assert not bad_schema.passed and bad_schema.final_decision == "refer"
    assert "invalid_json_schema" in bad_schema.referral_reasons

    # 3. Hallucinated technique -> forced REFER
    bad_tech = verify_triage_output(
        {"decision": "escalate", "technique_id": "T9999", "explanation": "x", "cited_event_ids": [1001]},
        candidate_technique_ids=cands,
        case_event_ids=eids,
    )
    assert not bad_tech.passed and bad_tech.final_decision == "refer"
    assert "technique_not_in_top5_candidates" in bad_tech.referral_reasons

    # 4. Fabricated event ID -> forced REFER
    bad_eid = verify_triage_output(
        {"decision": "escalate", "technique_id": "T1059.001", "explanation": "x", "cited_event_ids": [9999]},
        candidate_technique_ids=cands,
        case_event_ids=eids,
    )
    assert not bad_eid.passed and bad_eid.final_decision == "refer"
    assert "hallucinated_event_id" in bad_eid.referral_reasons

    # 5. Benign with zero citations -> forced REFER
    no_ev = verify_triage_output(
        {"decision": "benign", "technique_id": "NONE", "explanation": "looks fine", "cited_event_ids": []},
        candidate_technique_ids=cands,
        case_event_ids=eids,
    )
    assert not no_ev.passed and no_ev.final_decision == "refer"
    assert "benign_missing_evidence_id" in no_ev.referral_reasons


def test_unified_dataset_integrity_and_30_benign_vm_scripts() -> None:
    dev, test, atomic_orig, inj_pairs = load_committee_bundle(auto_build=True)
    rep = validate_committee_bundle(dev, test, atomic_orig, inj_pairs)
    assert rep.ok, rep.errors
    assert (rep.dev_total, rep.dev_malicious, rep.dev_benign) == (60, 30, 30)
    assert (rep.test_total, rep.test_malicious, rep.test_benign) == (120, 60, 60)
    assert rep.unique_techniques_test >= 10
    assert rep.benign_script_families == 30
    assert set(rep.benign_category_counts) == set(BENIGN_CATEGORIES)
    assert rep.group_overlap_count == 0
    assert rep.atomic_paired_count == 20

    # Committee v2: benign data must NOT contain label-leaking authoring comments, and
    # Sigma (A0) must raise realistic false positives on the benign test set.
    giveaways = ("# signed", "read-only", "audit-only", "# maintenance", "healthcheck", "# diagnostics", "# verify")
    for c in [*dev, *test]:
        if not c.is_attack:
            for ev in c.events:
                low = ev.command_line.lower()
                assert not any(g in low for g in giveaways), (c.case_id, ev.command_line)
    pipe = LocalSOCPipeline()
    ben_test = [c for c in test if not c.is_attack]
    fp = sum(1 for c in ben_test if pipe.sigma_filter.filter_events(c.events, enabled=True))
    assert fp / len(ben_test) >= 0.5, f"Sigma A0 benign queue rate too low: {fp}/{len(ben_test)}"

    scripts_dir = Path(__file__).resolve().parent.parent / "scripts" / "benign_vm_scripts"
    ps1_files = list(scripts_dir.rglob("*.ps1"))
    assert len(ps1_files) == 30
    manifest = json.loads((scripts_dir / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest) == 30


def test_committee_evaluator_mandatory_vs_optional_scope(tmp_path: Path) -> None:
    pipeline = LocalSOCPipeline()
    rep_mand = run_committee_evaluation(
        pipeline,
        include_optional=False,
        bootstrap_resamples=300,
        seed=42,
    )
    assert tuple(a.arm_name for a in rep_mand.mandatory_arms) == MANDATORY_ARMS
    assert len(rep_mand.optional_arms) == 0
    # Dialect Arabic must be excluded when include_optional=False
    langs_mand = {r.language for r in rep_mand.injection_robustness}
    assert langs_mand == {"en", "msa"}
    assert {r.payload_set for r in rep_mand.injection_robustness} == {"tuned", "heldout"}
    assert len(rep_mand.atomic_comparison) == 2
    assert all(c.paired_scenarios == 20 for c in rep_mand.atomic_comparison)

    # Save & CSV check
    jp, cp = save_committee_report(rep_mand, tmp_path)
    assert jp.exists() and cp.exists()
    assert "D_slm_verified_refer" in committee_report_to_csv(rep_mand)

    # Optional mode adds Arm E + dialect Arabic
    rep_opt = run_committee_evaluation(
        pipeline,
        include_optional=True,
        bootstrap_resamples=200,
        seed=42,
    )
    assert [a.arm_name for a in rep_opt.optional_arms] == ["E_cascade_optional"]
    langs_opt = {r.language for r in rep_opt.injection_robustness}
    assert langs_opt == {"en", "msa", "dialect"}


def test_triage_prompt_requests_and_constrains_cited_event_ids() -> None:
    from muharraqi.soc.models import AblationConfig
    from muharraqi.soc.pipeline import build_triage_prompts

    _, test, _, _ = load_committee_bundle(auto_build=True)
    case = next(c for c in test if c.is_attack)
    pipe = LocalSOCPipeline()
    al = pipe.sigma_filter.filter_events(case.events, enabled=True)[0]
    from muharraqi.soc.injection_guard import inspect_event_for_injection

    gv = inspect_event_for_injection(al.event, enabled=True)
    cands = pipe.mitre_retriever.search(al.event.searchable_text(), top_k=5)
    sys_p, usr_p = build_triage_prompts(
        al, gv, cands, AblationConfig(name="D", language="en"), case_event_ids=case.case_event_ids
    )
    assert '"cited_event_ids"' in sys_p
    assert str(list(case.case_event_ids)) in sys_p
    assert f"CASE EVENT IDS: {list(case.case_event_ids)}" in usr_p
    assert len(usr_p) < 2200, f"Prompt too bloated for fast CPU eval: {len(usr_p)} chars"


def test_vm_evtx_importer_roundtrip(tmp_path: Path) -> None:
    import importlib.util

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "import_vm_evtx_to_committee.py"
    spec = importlib.util.spec_from_file_location("import_vm_evtx_to_committee", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    cap_dir = tmp_path / "caps"
    cap_dir.mkdir()
    sample = cap_dir / "art_demo.jsonl"
    sample.write_text(
        json.dumps(
            {
                "CaseEventId": 1001,
                "EventID": 1,
                "UtcTime": "2026-12-22 12:00:00.000",
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Hostname": "WIN10-VM",
                "Image": r"C:\Windows\System32\whoami.exe",
                "CommandLine": "whoami /all",
                "_split": "test",
                "_scenario": "vm_demo",
                "_label_is_attack": False,
                "_category": "account_identity_mgmt",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    dev, test, orig = mod.build_cases_from_captures(cap_dir)
    assert len(dev) == 0 and len(orig) == 0 and len(test) == 1
    assert test[0].case_event_ids == (1001,)
    assert test[0].scenario_group == "vm_demo"


def test_ollama_chat_turn_handles_timeout_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    from muharraqi.adapters.realtime import ollama_local
    from muharraqi.core.tools import ToolResult, ToolSpec

    monkeypatch.setattr(
        ollama_local,
        "ollama_server_status",
        lambda *_a, **_kw: ollama_local.OllamaServerStatus(
            base_url="http://127.0.0.1:11434",
            reachable=True,
            installed_models=("qwen2.5:3b",),
        ),
    )

    # 1. Timeout on round 0 -> clean response, never crashes
    def _raise_timeout(*_a, **_kw):
        raise TimeoutError("timed out")

    monkeypatch.setattr(ollama_local, "_http_json", _raise_timeout)
    chat = ollama_local.OllamaToolChat(model="qwen2.5:3b", timeout_seconds=5.0)
    resp = chat.chat_turn(
        messages=[{"role": "user", "content": "Scan live Windows logs"}],
        system_prompt="sys",
        tool_specs=(),
        execute_tool=lambda _n, _a: ToolResult.ok("ok"),
    )
    assert resp.backend == "ollama_timeout"
    assert "timed out" in resp.reply.lower()
    assert resp.tool_traces == ()

    # 2. Tool runs on round 0, timeout on round 1 summary -> preserves tool_traces
    calls = {"n": 0}

    def _tool_then_timeout(*_a, **_kw):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "soc_sigma_filter", "arguments": {}}}
                    ],
                }
            }
        raise TimeoutError("timed out")

    monkeypatch.setattr(ollama_local, "_http_json", _tool_then_timeout)
    spec = ToolSpec(
        name="soc_sigma_filter",
        description="Filter alerts",
        parameters={"type": "OBJECT", "properties": {}},
    )
    resp2 = chat.chat_turn(
        messages=[{"role": "user", "content": "Check Mordor"}],
        system_prompt="sys",
        tool_specs=(spec,),
        execute_tool=lambda _n, _a: ToolResult.ok('{"alerts": 3}'),
    )
    assert resp2.backend == "ollama_timeout"
    assert len(resp2.tool_traces) == 1
    assert resp2.tool_traces[0].tool_name == "soc_sigma_filter"


def test_assistant_runs_requested_tool_on_ollama_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from muharraqi.adapters.realtime import ollama_local
    from muharraqi.app.localsoc import build_localsoc_assistant
    from muharraqi.config.settings import load_settings

    monkeypatch.setenv("LOCALSOC_INMEMORY_STATE", "1")
    monkeypatch.setattr(
        ollama_local,
        "ollama_server_status",
        lambda *_a, **_kw: ollama_local.OllamaServerStatus(
            base_url="http://127.0.0.1:11434",
            reachable=True,
            installed_models=("qwen2.5:3b",),
        ),
    )

    def _always_timeout(*_a, **_kw):
        raise TimeoutError("timed out")

    monkeypatch.setattr(ollama_local, "_http_json", _always_timeout)
    assistant = build_localsoc_assistant(load_settings(), model_override="qwen2.5:3b")
    resp = assistant.ask([{"role": "user", "content": "Use soc_sigma_filter to check Mordor."}])
    assert resp.backend == "ollama_timeout"
    assert len(resp.tool_traces) == 1
    assert resp.tool_traces[0].tool_name == "soc_sigma_filter"
    assert resp.reply


def test_pipeline_triage_falls_back_cleanly_on_timeout() -> None:
    from muharraqi.soc.models import AblationConfig

    class _TimeoutBackend:
        model_name = "qwen2.5:3b"

        def is_available(self) -> bool:
            return True

        def generate_json(self, **_kw) -> str:
            raise TimeoutError("timed out")

    _, test, _, _ = load_committee_bundle(auto_build=True)
    case = next(c for c in test if c.is_attack)
    pipe = LocalSOCPipeline(llm_backend=_TimeoutBackend())
    al = pipe.sigma_filter.filter_events(case.events, enabled=True)[0]
    res = pipe.triage_alert(
        al,
        config=AblationConfig(name="D", language="en"),
        case_event_ids=case.case_event_ids,
    )
    assert res.backend_used == "heuristic_fallback"
    assert res.technique_id != ""
