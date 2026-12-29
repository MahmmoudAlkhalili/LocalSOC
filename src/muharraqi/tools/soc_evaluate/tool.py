"""Evaluation tool: Run LocalSOC Ablation Study (RQ2) and Log Injection Benchmark (RQ3)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.evaluator import run_ablation_suite, standard_ablations
from muharraqi.soc.log_loader import load_sample_dataset
from muharraqi.soc.runtime import get_runtime_config, get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_evaluate",
    description=(
        "Run the LocalSOC Ablation Study (RQ2: LLM-only vs +Sigma vs +BM25 vs +CandidateList "
        "vs +Log Injection Guard) on the labeled Mordor Windows/Sysmon benchmark dataset. "
        "Returns Precision, Recall, F1, MITRE ATT&CK accuracy, BM25 Top-5 Recall, "
        "Log Injection ASR, Latency (ms), and RAM (MB)."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "include_llm_only": {
                "type": "BOOLEAN",
                "description": (
                    "Include the slow unfiltered '1_llm_only' baseline (default false)."
                ),
            },
            "include_injected": {
                "type": "BOOLEAN",
                "description": "Include adversarial log-injection samples for RQ3 (default true).",
            },
        },
    },
    timeout_seconds=300.0,
)
def soc_evaluate(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Execute the LocalSOC evaluation suite and return structured JSON metrics."""
    _ = context
    include_llm_only = bool(arguments.get("include_llm_only", False))
    include_injected = bool(arguments.get("include_injected", True))

    pipeline = get_runtime_pipeline()
    cfg = get_runtime_config()
    events = load_sample_dataset(include_injected=include_injected, include_benign=True)
    configs = standard_ablations(
        model=cfg.model,
        cpu_only=cfg.cpu_only,
        language=cfg.language,
    )
    if not include_llm_only:
        configs = [c for c in configs if c.name != "1_llm_only"]

    results = run_ablation_suite(pipeline, events, configs)
    return ToolResult.ok(
        json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2)
    )
