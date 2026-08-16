"""Wave 4, the lean version: self_query - the live capability catalog.

The whole point of the tool is answering from live state, so every test
builds its own registry and points the seam at it; nothing depends on what
happens to be discovered in this process.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolResult, ToolSpec
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import RegisteredTool, ToolRegistry
from muharraqi.tools.self_query import tool as sq_module
from muharraqi.tools.self_query.tool import self_query


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


def _registry_of(*specs: ToolSpec) -> ToolRegistry:
    registry = ToolRegistry()
    for spec in specs:
        registry.register(
            RegisteredTool(spec=spec, handler=lambda a, c: ToolResult.ok("unused"))
        )
    return registry


_SEARCH = ToolSpec(
    name="web_search",
    description="Search the web for current facts.",
    parameters={
        "type": "OBJECT",
        "properties": {
            "query": {"type": "STRING", "description": "What to search for."},
            "mode": {"type": "STRING", "description": "'search' or 'news'."},
        },
        "required": ["query"],
    },
    timeout_seconds=25.0,
)
_STATUS = ToolSpec(name="system_status", description="CPU, memory, disk.")
_ODD = ToolSpec(name="quantum_radar", description="Not in any group.")


def test_the_overview_counts_and_groups_the_live_roster(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sq_module, "_registry", lambda: _registry_of(_SEARCH, _STATUS, _ODD))

    result = self_query({}, _context())

    assert not result.failed
    assert "3 tools" in result.text
    assert "web and media: web_search" in result.text
    assert "system and desktop: system_status" in result.text
    assert "other: quantum_radar" in result.text
    assert "not built yet" in result.text


def test_a_tool_is_found_fuzzily_and_described_with_its_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sq_module, "_registry", lambda: _registry_of(_SEARCH, _STATUS))

    result = self_query({"topic": "search"}, _context())

    assert not result.failed
    assert "web_search: Search the web" in result.text
    assert "query (required)" in result.text
    assert "mode - " in result.text
    assert "25 seconds" in result.text


def test_a_no_argument_tool_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sq_module, "_registry", lambda: _registry_of(_STATUS))
    result = self_query({"topic": "system_status"}, _context())
    assert "no arguments" in result.text


def test_an_unknown_capability_is_honestly_not_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sq_module, "_registry", lambda: _registry_of(_SEARCH))
    result = self_query({"topic": "teleport"}, _context())
    assert not result.failed
    assert "not built" in result.text


def test_the_prompt_topic_reports_the_real_assembly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sq_module, "_registry", lambda: _registry_of(_SEARCH))

    result = self_query({"topic": "prompt"}, _context())

    assert not result.failed
    assert "assembled fresh" in result.text
    assert "capability_manifest" in result.text
    assert "base_personality" in result.text


def test_an_empty_registry_is_an_honest_answer_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sq_module, "_registry", lambda: ToolRegistry())
    result = self_query({}, _context())
    assert not result.failed
    assert "no tools" in result.text


def test_self_query_is_discovered_with_the_roster() -> None:
    registry = ToolRegistry()
    assert registry.discover() == []
    assert "self_query" in registry
