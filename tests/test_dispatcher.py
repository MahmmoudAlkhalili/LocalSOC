"""Tool dispatch: correctness, and honesty when things go wrong."""

from __future__ import annotations

import asyncio
import time

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolCall, ToolResult
from muharraqi.kernel.dispatcher import ToolDispatcher
from muharraqi.tools.registry import ToolRegistry, tool


def _dispatcher(registry: ToolRegistry) -> tuple[ToolDispatcher, RecordingPresenter]:
    presenter = RecordingPresenter()
    return ToolDispatcher(registry, presenter), presenter


def test_a_successful_call_reports_its_result() -> None:
    registry = ToolRegistry()

    @tool(name="greet", description="Greet someone.", registry=registry)
    def greet(arguments, context):  # type: ignore[no-untyped-def]
        return f"Hello, {arguments['name']}."

    dispatcher, presenter = _dispatcher(registry)
    invocation = asyncio.run(
        dispatcher.dispatch(ToolCall(id="1", name="greet", arguments={"name": "Ahmed"}))
    )

    assert invocation.result.text == "Hello, Ahmed."
    assert not invocation.result.failed
    assert presenter.tools_started == ["greet"]
    assert presenter.tools_finished[0][2] is False  # not failed


def test_an_unknown_tool_is_reported_not_raised() -> None:
    """The model sometimes invents a name; that must not end the session."""
    registry = ToolRegistry()

    @tool(name="real", description="Real tool.", registry=registry)
    def real(arguments, context):  # type: ignore[no-untyped-def]
        return "ok"

    dispatcher, _ = _dispatcher(registry)
    invocation = asyncio.run(dispatcher.dispatch(ToolCall(id="1", name="imaginary")))

    assert invocation.result.failed
    assert "imaginary" in invocation.result.text
    assert "real" in invocation.result.text  # tells the model what does exist


def test_a_raising_tool_becomes_an_honest_failure() -> None:
    registry = ToolRegistry()

    @tool(name="explode", description="Always fails.", registry=registry)
    def explode(arguments, context):  # type: ignore[no-untyped-def]
        raise RuntimeError("disk on fire")

    dispatcher, presenter = _dispatcher(registry)
    invocation = asyncio.run(dispatcher.dispatch(ToolCall(id="1", name="explode")))

    assert invocation.result.failed
    assert "disk on fire" in invocation.result.text
    assert presenter.tools_finished[0][2] is True  # marked failed


def test_a_hanging_tool_cannot_strand_the_voice_turn() -> None:
    """A tool that overruns must not hold the conversation open waiting for it."""
    registry = ToolRegistry()

    @tool(
        name="slowpoke",
        description="Takes far too long.",
        timeout_seconds=0.05,
        registry=registry,
    )
    def slowpoke(arguments, context):  # type: ignore[no-untyped-def]
        time.sleep(1.0)
        return "eventually"

    dispatcher, _ = _dispatcher(registry)

    async def scenario() -> tuple[object, float]:
        # Timed inside the loop: what matters is how long the *turn* waits, not
        # how long the abandoned worker thread keeps running afterwards.
        started = time.monotonic()
        invocation = await dispatcher.dispatch(ToolCall(id="1", name="slowpoke"))
        return invocation, time.monotonic() - started

    invocation, elapsed = asyncio.run(scenario())

    assert invocation.result.failed  # type: ignore[attr-defined]
    assert "did not finish" in invocation.result.text  # type: ignore[attr-defined]
    assert elapsed < 0.5  # gave up on schedule instead of waiting out the tool
    dispatcher.shutdown()


def test_a_failing_tool_never_reports_success() -> None:
    """The honesty rule, enforced in code rather than left to a prompt."""
    registry = ToolRegistry()

    @tool(name="honest", description="Reports its own failure.", registry=registry)
    def honest(arguments, context):  # type: ignore[no-untyped-def]
        return ToolResult.failure("I could not reach the service.")

    dispatcher, _ = _dispatcher(registry)
    invocation = asyncio.run(dispatcher.dispatch(ToolCall(id="1", name="honest")))
    assert invocation.result.failed


def test_several_calls_run_concurrently() -> None:
    registry = ToolRegistry()

    @tool(name="wait_a_bit", description="Sleeps briefly.", registry=registry)
    def wait_a_bit(arguments, context):  # type: ignore[no-untyped-def]
        time.sleep(0.2)
        return "done"

    dispatcher, _ = _dispatcher(registry)
    calls = [ToolCall(id=str(n), name="wait_a_bit") for n in range(4)]

    started = time.monotonic()
    invocations = asyncio.run(dispatcher.dispatch_all(calls))
    elapsed = time.monotonic() - started

    assert len(invocations) == 4
    assert all(not inv.result.failed for inv in invocations)
    # Four 0.2s tools run together finish nearer 0.2s than 0.8s.
    assert elapsed < 0.6
