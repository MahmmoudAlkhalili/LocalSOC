"""Stage 4 tool: Retrieve top-K MITRE ATT&CK candidate techniques using local BM25."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.soc.runtime import get_runtime_pipeline
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool


@tool(
    name="soc_mitre_search",
    description=(
        "Search the local MITRE ATT&CK Enterprise Windows knowledge base using Okapi BM25 "
        "retrieval (offline, zero GPU). Pass suspicious indicators, process names, command "
        "lines, Event IDs, or a technique ID (e.g. 'T1059.001' or 'vssadmin delete shadows') "
        "to get the top-K candidate techniques with tactics, descriptions, and mitigations."
    ),
    parameters={
        "type": "OBJECT",
        "properties": {
            "query": {
                "type": "STRING",
                "description": "Security indicators, command line, alert title, or ATT&CK ID.",
            },
            "top_k": {
                "type": "INTEGER",
                "description": "Number of candidate techniques to retrieve (default 5).",
            },
        },
        "required": ["query"],
    },
    timeout_seconds=15.0,
)
def soc_mitre_search(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    """Retrieve grounded MITRE ATT&CK candidates via BM25."""
    _ = context
    query = str(arguments.get("query") or "").strip()
    if not query:
        return ToolResult.failure("Please provide a non-empty 'query' for MITRE ATT&CK search.")
    raw_k = arguments.get("top_k")
    try:
        parsed_k = int(raw_k) if raw_k is not None and not isinstance(raw_k, bool) else 5
    except (TypeError, ValueError):
        parsed_k = 5
    top_k = max(1, min(15, parsed_k))

    pipeline = get_runtime_pipeline()
    exact = pipeline.mitre_retriever.get(query)
    candidates = pipeline.mitre_retriever.search(query, top_k=top_k)

    payload: dict[str, Any] = {
        "query": query,
        "catalog_size": len(pipeline.mitre_retriever.techniques),
        "candidates": [c.to_dict() for c in candidates],
    }
    already_present = any(
        exact is not None and c.technique.technique_id == exact.technique_id for c in candidates
    )
    if exact is not None and not already_present:
        payload["exact_match"] = {
            "technique_id": exact.technique_id,
            "name": exact.name,
            "tactics": list(exact.tactics),
            "description": exact.description,
            "mitigation": exact.mitigation,
        }
    return ToolResult.ok(json.dumps(payload, ensure_ascii=False, indent=2))
