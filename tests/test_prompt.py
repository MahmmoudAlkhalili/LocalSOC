"""The prompt pipeline: named steps, guarded steps, honest audit."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from muharraqi.core.tools import ToolSpec
from muharraqi.kernel.personality import BASE_PERSONALITY
from muharraqi.kernel.prompt import STEPS, PromptContext, assemble


def _ctx(**overrides: object) -> PromptContext:
    defaults: dict[str, object] = {
        "tools": (ToolSpec(name="system_status", description="Machine health."),),
        "now": lambda: datetime(2026, 8, 4, 21, 30),
        # A root that never exists: memory steps must skip, not read real state.
        "data_root": Path("Z:/definitely-absent-muharraqi-test-root"),
    }
    defaults.update(overrides)
    return PromptContext(**defaults)  # type: ignore[arg-type]


def test_the_personality_carries_its_defining_traits() -> None:
    """The soul of the old project must survive the move, verbatim themes."""
    for marker in (
        "محرقي",                      # the true name
        "JARVIS",                     # the English alias
        "Ahmed",                      # the owner
        "BAHRAINI DIALECT",           # the tongue
        "CAVEMAN BREVITY",            # the length rule
        "ONE LANGUAGE PER REPLY",     # no doubled languages
        "HONESTY — NEVER FABRICATE SUCCESS",
        "SILENCE DISCIPLINE",
        "[PROACTIVE_CHECK]",          # injected-message protocol
        "THE TWO DOORS",              # conversation vs task
    ):
        assert marker in BASE_PERSONALITY, f"personality lost its {marker!r} section"


def test_the_personality_never_mentions_tools_that_do_not_exist() -> None:
    """Honesty applies to us too: no instructions about ghost capabilities."""
    for ghost in (
        "spatial_radar",
        "screen_process",
        "computer_settings",
        "agent_task",
        "web_search",
        "shutdown_jarvis",
        "comet_control",
        "multi-provider failover",
    ):
        assert ghost not in BASE_PERSONALITY, (
            f"personality instructs about {ghost!r}, which is not built"
        )


def test_assembly_orders_context_first_and_personality_last() -> None:
    assembled = assemble(_ctx())
    names = [name for name, _ in STEPS]
    assert names[0] == "time"
    assert names[-1] == "base_personality"
    # And the text itself honors it: the time header precedes the persona.
    assert assembled.text.index("[CURRENT DATE & TIME]") < assembled.text.index(
        "MUHARRAQI CORE PROTOCOL"
    )


def test_the_prompt_reflects_the_live_clock_and_roster() -> None:
    assembled = assemble(_ctx())
    assert "Tuesday, August 04, 2026" in assembled.text
    assert "system_status: Machine health." in assembled.text


def test_no_tools_is_stated_honestly_not_hidden() -> None:
    assembled = assemble(_ctx(tools=()))
    assert "You currently have NO tools" in assembled.text


def test_android_tool_injects_hard_phone_routing() -> None:
    android = ToolSpec(name="android_control", description="Control Android through ADB.")

    assembled = assemble(_ctx(tools=(android,)))

    assert "[ANDROID TASK ROUTING — HARD RULE]" in assembled.text
    assert "android_task worker is unavailable" in assembled.text
    assert "Phone inputs are disabled" in assembled.text
    assert "READ-ONLY" in assembled.text
    assert "read_screen" in assembled.text


def test_android_worker_takes_priority_and_cannot_self_approve() -> None:
    assembled = assemble(_ctx(tools=(
        ToolSpec(name="android_control", description="Android primitives"),
        ToolSpec(name="android_task", description="Android worker"),
    )))
    assert "MUST use android_task start" in assembled.text
    assert "STARTED, not completed" in assembled.text
    assert "Never obtain/click/submit approval through another tool" in assembled.text
    assert "Voice is the primary interface" in assembled.text
    assert "never ask the user to type a task" in assembled.text
    assert "disabled in code" in assembled.text
    assert "verified=true" in assembled.text
    assert "Call the tool FIRST" in assembled.text


def test_a_broken_step_is_skipped_and_reported_never_fatal() -> None:
    """One broken store must not stop the assistant from connecting."""

    def explode(ctx: PromptContext) -> str:
        raise RuntimeError("the memory store is on fire")

    steps = (("broken_store", explode), *STEPS)
    assembled = assemble(_ctx(), steps=steps)

    # Everything else still made it in...
    assert "MUHARRAQI CORE PROTOCOL" in assembled.text
    # ...and the audit says exactly what happened rather than hiding it.
    assert assembled.failed_names == ("broken_store",)
    report = next(step for step in assembled.steps if step.name == "broken_store")
    assert report.injected is False
    assert "on fire" in (report.error or "")
    assert "FAILED: broken_store" in assembled.summary()


def test_the_audit_names_every_injected_step() -> None:
    assembled = assemble(_ctx())
    assert assembled.injected_names == (
        "time",
        "identity",
        "capability_manifest",
        "self_prompt_discipline",
        "base_personality",
    )
    # The memory steps exist in the pipeline and honestly reported "nothing
    # to say" against an empty store - present, skipped, not failed.
    skipped = {step.name for step in assembled.steps if not step.injected}
    assert {"long_term_memory", "dialect", "episodes", "journal_tail"} <= skipped
    assert assembled.failed_names == ()
    # Chars are real, so an audit can spot a suspiciously shrunken part.
    assert all(step.chars > 0 for step in assembled.steps if step.injected)
