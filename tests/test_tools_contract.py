"""The tool contract, including the guard that keeps the socket alive."""

from __future__ import annotations

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolCall, ToolResult, ToolSpec
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry, tool


def test_a_tool_without_parameters_omits_the_field_entirely() -> None:
    """An empty object schema closes the realtime socket; omission is correct."""
    declaration = ToolSpec(name="ping", description="Ping.").declaration()
    assert declaration == {"name": "ping", "description": "Ping."}
    assert "parameters" not in declaration


def test_an_explicitly_empty_object_schema_is_also_stripped() -> None:
    spec = ToolSpec(
        name="ping",
        description="Ping.",
        parameters={"type": "OBJECT", "properties": {}},
    )
    assert "parameters" not in spec.declaration()


def test_a_real_schema_survives_untouched() -> None:
    schema = {
        "type": "OBJECT",
        "properties": {"city": {"type": "STRING", "description": "City name."}},
        "required": ["city"],
    }
    declaration = ToolSpec(name="weather", description="Weather.", parameters=schema).declaration()
    assert declaration["parameters"] == schema


def test_a_spec_must_be_usable() -> None:
    with pytest.raises(ValueError):
        ToolSpec(name="not an identifier", description="x")
    with pytest.raises(ValueError):
        ToolSpec(name="ok", description="   ")
    with pytest.raises(ValueError):
        ToolSpec(name="ok", description="fine", timeout_seconds=0)


def test_registering_the_same_name_twice_raises() -> None:
    """A silently replaced tool is the bug a registry exists to prevent."""
    registry = ToolRegistry()

    @tool(name="duplicate", description="First.", registry=registry)
    def first(arguments, context):  # type: ignore[no-untyped-def]
        return "first"

    with pytest.raises(ValueError, match="already registered"):

        @tool(name="duplicate", description="Second.", registry=registry)
        def second(arguments, context):  # type: ignore[no-untyped-def]
            return "second"


def test_a_string_return_becomes_a_successful_result() -> None:
    registry = ToolRegistry()

    @tool(name="echo", description="Echo.", registry=registry)
    def echo(arguments, context):  # type: ignore[no-untyped-def]
        return f"heard {arguments['word']}"

    registered = registry.get("echo")
    assert registered is not None
    result = registered.run({"word": "hello"}, ToolContext(presenter=RecordingPresenter()))
    assert result == ToolResult(text="heard hello", silent=False, failed=False)


def test_declarations_are_ordered_so_diffs_stay_readable() -> None:
    registry = ToolRegistry()
    for name in ("zebra", "alpha", "mango"):

        @tool(name=name, description=f"{name}.", registry=registry)
        def handler(arguments, context):  # type: ignore[no-untyped-def]
            return "ok"

    assert [d["name"] for d in registry.declarations()] == ["alpha", "mango", "zebra"]


def test_the_shipped_slice_is_discovered_and_declarable() -> None:
    registry = ToolRegistry()
    failures = registry.discover()
    assert failures == []
    assert "system_status" in registry

    declaration = registry.get("system_status").spec.declaration()  # type: ignore[union-attr]
    assert "parameters" not in declaration  # takes no arguments

    result = registry.get("system_status").run(  # type: ignore[union-attr]
        {}, ToolContext(presenter=RecordingPresenter())
    )
    assert not result.failed
    assert result.text.endswith(".")


def test_tool_call_defaults_to_no_arguments() -> None:
    assert ToolCall(id="1", name="system_status").arguments == {}
