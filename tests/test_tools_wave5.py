"""Wave 5: the self-modification stack.

Everything dangerous runs against a FAKE project tree (the ``fake_project``
fixture patches the selfcode root seam) and a scratch data directory - the
real source is never touched, no model is called, nothing is cloned, and
nothing ever actually restarts.
"""

from __future__ import annotations

import json
import subprocess
import time
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolResult, ToolSpec
from muharraqi.kernel.prompt import PromptContext, assemble
from muharraqi.tools import capability_store, claude_code, selfcode
from muharraqi.tools.capability_catalog.tool import capability_catalog
from muharraqi.tools.capability_run import tool as caprun_module
from muharraqi.tools.capability_run.tool import capability_run
from muharraqi.tools.context import ToolContext
from muharraqi.tools.feature_hub import tool as hub_module
from muharraqi.tools.feature_hub.tool import feature_hub
from muharraqi.tools.learn_capability import tool as learn_module
from muharraqi.tools.learn_capability.tool import learn_capability
from muharraqi.tools.registry import RegisteredTool, ToolRegistry
from muharraqi.tools.restart_self import tool as restart_module
from muharraqi.tools.restart_self.tool import restart_self
from muharraqi.tools.self_develop.tool import self_develop
from muharraqi.tools.self_edit.tool import self_edit
from muharraqi.tools.self_expand import tool as expand_module
from muharraqi.tools.self_expand.tool import self_expand
from muharraqi.tools.self_heal import tool as heal_module
from muharraqi.tools.self_heal.tool import self_heal
from muharraqi.tools.skill_installer.tool import skill_installer


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


@pytest.fixture()
def fake_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A scratch project tree + scratch data dir; the real source is safe."""
    root = tmp_path / "proj"
    (root / "src" / "muharraqi" / "tools").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "muharraqi" / "demo.py").write_text(
        "GREETING = 'hello'\n\n\ndef greet() -> str:\n    return GREETING\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(selfcode, "project_root", lambda: root)
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path / "data"))
    return root


# ── the selfcode substrate ───────────────────────────────────────────────────


def test_paths_outside_the_tree_are_refused(fake_project: Path) -> None:
    with pytest.raises(selfcode.SelfCodeError, match="outside the project"):
        selfcode.guarded_path("C:/Windows/system32/evil.py", must_exist=False)


def test_secrets_and_dotfiles_and_non_python_are_refused(fake_project: Path) -> None:
    with pytest.raises(selfcode.SelfCodeError, match="secrets"):
        selfcode.guarded_path("src/muharraqi/secrets.json", must_exist=False)
    with pytest.raises(selfcode.SelfCodeError, match="hidden"):
        selfcode.guarded_path("src/.hidden/x.py", must_exist=False)
    with pytest.raises(selfcode.SelfCodeError, match=r"\.py"):
        selfcode.guarded_path("src/muharraqi/notes.txt", must_exist=False)
    with pytest.raises(selfcode.SelfCodeError, match="src/ or tests/"):
        selfcode.guarded_path("data/state/memory.py", must_exist=False)


def test_a_broken_change_rolls_back_and_keeps_a_backup(fake_project: Path) -> None:
    path = fake_project / "src" / "muharraqi" / "demo.py"
    original = path.read_text(encoding="utf-8")

    with pytest.raises(selfcode.SelfCodeError, match="rolled the file back"):
        selfcode.apply_change(path, "def broken(:\n")

    assert path.read_text(encoding="utf-8") == original, "the airlock must hold"
    assert selfcode.latest_backup(path) is not None, "the backup must survive"


def test_a_good_change_applies_and_reports_load_state(fake_project: Path) -> None:
    path = fake_project / "src" / "muharraqi" / "demo.py"
    note = selfcode.apply_change(path, "GREETING = 'salam'\n")
    assert "not loaded" in note
    assert "salam" in path.read_text(encoding="utf-8")


def test_the_spine_check_names_the_broken_file(fake_project: Path) -> None:
    assert selfcode.spine_check() == []
    (fake_project / "src" / "muharraqi" / "bad.py").write_text("def x(:\n", encoding="utf-8")
    broken = selfcode.spine_check()
    assert len(broken) == 1
    assert "bad.py" in broken[0]


# ── self_edit ────────────────────────────────────────────────────────────────


def test_self_edit_edits_exactly_one_match(fake_project: Path) -> None:
    result = self_edit(
        {"action": "edit", "path": "src/muharraqi/demo.py",
         "find": "GREETING = 'hello'", "replace": "GREETING = 'marhaba'"},
        _context(),
    )
    assert not result.failed
    path = fake_project / "src" / "muharraqi" / "demo.py"
    assert "marhaba" in path.read_text(encoding="utf-8")


def test_self_edit_refuses_ambiguous_and_absent_finds(fake_project: Path) -> None:
    path = fake_project / "src" / "muharraqi" / "demo.py"
    path.write_text("x = 1\nx = 1\n", encoding="utf-8")
    ambiguous = self_edit(
        {"action": "edit", "path": "src/muharraqi/demo.py", "find": "x = 1", "replace": "y"},
        _context(),
    )
    assert ambiguous.failed and "2 times" in ambiguous.text
    absent = self_edit(
        {"action": "edit", "path": "src/muharraqi/demo.py", "find": "never", "replace": "y"},
        _context(),
    )
    assert absent.failed and "not in" in absent.text


def test_self_edit_breaking_edit_rolls_back(fake_project: Path) -> None:
    path = fake_project / "src" / "muharraqi" / "demo.py"
    original = path.read_text(encoding="utf-8")
    result = self_edit(
        {"action": "edit", "path": "src/muharraqi/demo.py",
         "find": "def greet() -> str:", "replace": "def greet( -> str:"},
        _context(),
    )
    assert result.failed and "rolled the file back" in result.text
    assert path.read_text(encoding="utf-8") == original


def test_self_edit_rollback_restores_the_previous_version(fake_project: Path) -> None:
    self_edit(
        {"action": "edit", "path": "src/muharraqi/demo.py",
         "find": "'hello'", "replace": "'v2'"},
        _context(),
    )
    result = self_edit({"action": "rollback", "path": "src/muharraqi/demo.py"}, _context())
    assert not result.failed
    path = fake_project / "src" / "muharraqi" / "demo.py"
    assert "'hello'" in path.read_text(encoding="utf-8")


def test_self_edit_never_touches_secrets(fake_project: Path) -> None:
    result = self_edit(
        {"action": "read", "path": "src/muharraqi/secrets.json"}, _context()
    )
    assert result.failed and "secrets" in result.text


# ── restart_self ─────────────────────────────────────────────────────────────


def test_restart_is_refused_while_the_spine_is_broken(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (fake_project / "src" / "muharraqi" / "bad.py").write_text("def x(:\n", encoding="utf-8")

    def must_not_spawn() -> None:
        raise AssertionError("a broken tree must never be relaunched")

    monkeypatch.setattr(restart_module, "_spawn_relauncher", must_not_spawn)
    monkeypatch.setattr(restart_module, "_schedule_exit", must_not_spawn)

    result = restart_self({"action": "restart"}, _context())

    assert result.failed
    assert "REFUSED" in result.text and "bad.py" in result.text


def test_restart_writes_the_marker_and_spawns(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    monkeypatch.setattr(restart_module, "_spawn_relauncher", lambda: events.append("spawn"))
    monkeypatch.setattr(restart_module, "_schedule_exit", lambda: events.append("exit"))

    result = restart_self({"action": "restart", "reason": "load ext_calc"}, _context())

    assert not result.failed
    assert events == ["spawn", "exit"]
    marker = json.loads(restart_module.marker_path().read_text(encoding="utf-8"))
    assert marker["reason"] == "load ext_calc"


def test_status_reports_pending_slices(fake_project: Path) -> None:
    slice_dir = fake_project / "src" / "muharraqi" / "tools" / "ext_new"
    slice_dir.mkdir(parents=True)
    (slice_dir / "tool.py").write_text("# placeholder\n", encoding="utf-8")

    result = restart_self({"action": "status"}, _context())

    assert not result.failed
    assert "ext_new" in result.text


def test_a_fresh_restart_marker_reaches_the_prompt(
    fake_project: Path, tmp_path: Path
) -> None:
    data_root = tmp_path / "data"
    restart_module._write_marker("apply the fix")
    frozen = datetime.now() + timedelta(seconds=30)

    assembled = assemble(PromptContext(data_root=data_root, now=lambda: frozen))

    assert "restart_note" in assembled.injected_names
    assert "restarted yourself successfully" in assembled.text

    stale = datetime.now() + timedelta(hours=2)
    again = assemble(PromptContext(data_root=data_root, now=lambda: stale))
    assert "restart_note" not in again.injected_names, "old restarts are not news"


# ── self_develop ─────────────────────────────────────────────────────────────


def _delegation(
    monkeypatch: pytest.MonkeyPatch, *, summary: str = "SUMMARY: Done, gate green.", code: int = 0
) -> dict[str, list[Any]]:
    """Stand in for Claude Code: the launch seam writes the result at once,
    the waiter polls fast, and relaunches are recorded instead of happening."""
    seen: dict[str, list[Any]] = {"launches": [], "relaunches": []}
    claude_code._jobs.clear()
    monkeypatch.setattr(claude_code, "find_claude", lambda: "claude")
    monkeypatch.setattr(claude_code, "_POLL_S", 0.01)

    def fake_launch(claude: str, brief: Path, result: Path, done: Path, cwd: Path) -> None:
        seen["launches"].append(brief.read_text(encoding="utf-8"))
        result.write_text(f"working...\n{summary}\n", encoding="utf-8")
        done.write_text(str(code), encoding="utf-8")

    monkeypatch.setattr(claude_code, "_launch", fake_launch)
    monkeypatch.setattr(
        claude_code, "_schedule_relaunch", lambda reason: seen["relaunches"].append(reason)
    )
    return seen


def _settle() -> None:
    """Wait for every job's waiter thread to deliver its outcome.

    The launch seam fires BEFORE ``start_job`` registers the job, so when the
    whole flow runs on a background thread (self_heal's check) there is an
    instant where a launch was seen but the job table is still empty. An empty
    table therefore means "not started yet", never "all settled" - treating it
    as settled made this helper return early and flake.
    """
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        with claude_code._lock:
            jobs = list(claude_code._jobs.values())
        if jobs and all(job.handled for job in jobs):
            return
        time.sleep(0.01)
    raise AssertionError("a Claude job never completed")


def test_develop_new_tool_briefs_claude_and_restarts_on_success(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.tools.self_develop import tool as develop_module

    seen = _delegation(monkeypatch, summary="SUMMARY: Added the dice tool, gate green.")
    monkeypatch.setattr(develop_module, "_known_tools", set)  # nothing exists yet
    presenter = RecordingPresenter()

    result = self_develop(
        {"mode": "new_tool", "goal": "roll a dice", "name": "dice"},
        ToolContext(presenter=presenter),
    )

    assert not result.failed
    assert "Claude Code is on it" in result.text
    brief = seen["launches"][0]
    assert "src/muharraqi/tools/dice/" in brief and "roll a dice" in brief
    assert "SUMMARY:" in brief, "the brief must demand the spoken summary line"
    _settle()
    assert any("Added the dice tool" in note for note in presenter.notices)
    assert seen["relaunches"] == ["apply the new dice tool"]


def test_develop_checks_for_an_existing_tool_before_building(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The owner's rule: check first, tell him either way, build only when new."""
    from muharraqi.tools.self_develop import tool as develop_module

    seen = _delegation(monkeypatch)
    monkeypatch.setattr(develop_module, "_known_tools", lambda: {"dice_roll", "weather"})

    exact = self_develop({"mode": "new_tool", "goal": "x", "name": "dice-roll"}, _context())
    assert not exact.failed and "already exists" in exact.text
    assert seen["launches"] == [], "an existing tool must not be rebuilt"

    similar = self_develop({"mode": "new_tool", "goal": "x", "name": "roll_dice"}, _context())
    assert "dice_roll" in similar.text and "not started" in similar.text
    assert seen["launches"] == []

    forced = self_develop(
        {"mode": "new_tool", "goal": "x", "name": "roll_dice", "force": "yes"}, _context()
    )
    assert "Claude Code is on it" in forced.text and len(seen["launches"]) == 1

    fresh = self_develop({"mode": "new_tool", "goal": "x", "name": "coin_flip"}, _context())
    assert fresh.text.startswith("No tool called coin_flip exists yet")
    assert len(seen["launches"]) == 2
    _settle()


def test_develop_improve_names_the_file_and_can_skip_the_restart(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _delegation(monkeypatch)
    presenter = RecordingPresenter()

    result = self_develop(
        {"mode": "improve", "goal": "greet louder", "path": "src/muharraqi/demo.py",
         "restart": "no"},
        ToolContext(presenter=presenter),
    )

    assert not result.failed
    assert "src/muharraqi/demo.py" in seen["launches"][0]
    _settle()
    assert seen["relaunches"] == [], "restart='no' must be honoured"
    assert any("restart yourself" in note for note in presenter.notices)


def test_develop_reports_a_claude_failure_without_restarting(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _delegation(monkeypatch, summary="SUMMARY: I could not do it, the gate is red.")
    presenter = RecordingPresenter()

    self_develop({"goal": "anything"}, ToolContext(presenter=presenter))
    _settle()

    assert seen["relaunches"] == []
    assert any("could not finish" in note for note in presenter.notices)


def test_develop_refuses_to_restart_onto_a_broken_spine(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _delegation(monkeypatch)
    (fake_project / "src" / "muharraqi" / "broken.py").write_text("def (:\n", encoding="utf-8")
    presenter = RecordingPresenter()

    self_develop({"goal": "anything"}, ToolContext(presenter=presenter))
    _settle()

    assert seen["relaunches"] == []
    assert any("does not parse" in note for note in presenter.notices)


def test_develop_without_claude_installed_is_honest(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(claude_code, "find_claude", lambda: None)
    result = self_develop({"goal": "anything"}, _context())
    assert result.failed
    assert "not installed" in result.text


def test_develop_status_describes_jobs(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _delegation(monkeypatch)
    self_develop({"mode": "new_tool", "goal": "x", "name": "thing"}, _context())
    _settle()
    status = self_develop({"mode": "status"}, _context())
    assert "the new thing tool" in status.text and "done" in status.text


def test_claude_results_are_read_whatever_powershell_encoded(tmp_path: Path) -> None:
    """Seen live: Tee-Object writes UTF-16 - the SUMMARY line must survive."""
    utf16 = tmp_path / "result.txt"
    utf16.write_bytes("working\nSUMMARY: Done.\n".encode("utf-16"))
    assert claude_code.extract_summary(claude_code.read_text_any(utf16)) == "Done."
    bom8 = tmp_path / "bom.txt"
    bom8.write_bytes(b"\xef\xbb\xbfSUMMARY: Also done.\n")
    assert claude_code.extract_summary(claude_code.read_text_any(bom8)) == "Also done."


def test_claude_summary_judgement() -> None:
    assert claude_code.judge(0, "blah\nSUMMARY: Added it, gate green.").ok
    assert claude_code.judge(None, "SUMMARY: Added it.").ok, "interactive mode has no exit code"
    assert not claude_code.judge(1, "SUMMARY: Added it.").ok, "a bad exit code fails"
    assert not claude_code.judge(0, "SUMMARY: I could not add it.").ok
    missing = claude_code.judge(0, "some output without the line")
    assert "some output" in missing.summary


def test_an_interactive_claude_finishes_by_writing_the_result_file(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interactive mode has no exit flag: the written SUMMARY alone ends the wait,
    and the brief must tell Claude where to write it."""
    claude_code._jobs.clear()
    monkeypatch.setattr(claude_code, "find_claude", lambda: "claude")
    monkeypatch.setattr(claude_code, "_POLL_S", 0.01)
    briefs: list[str] = []

    def interactive_launch(claude: str, brief: Path, result: Path, done: Path, cwd: Path) -> None:
        briefs.append(brief.read_text(encoding="utf-8"))
        result.write_text("SUMMARY: Built it, gate green.\n", encoding="utf-8")  # no done.flag

    monkeypatch.setattr(claude_code, "_launch", interactive_launch)
    outcomes: list[claude_code.Outcome] = []

    job = claude_code.start_job("develop", "the thing", "build the thing", outcomes.append)
    _settle()

    assert str(job.result_path) in briefs[0], "the brief must name the result file"
    assert outcomes and outcomes[0].ok and outcomes[0].exit_code is None
    assert outcomes[0].summary == "Built it, gate green."


# ── self_heal ────────────────────────────────────────────────────────────────


def _fake_traceback(root: Path) -> str:
    file = root / "src" / "muharraqi" / "demo.py"
    return (
        "Traceback (most recent call last):\n"
        f'  File "{file}", line 4, in greet\n'
        "    return GREETING + 1\n"
        "TypeError: can only concatenate str (not \"int\") to str\n"
    )


def test_heal_scans_then_hands_the_error_to_claude(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: _fake_traceback(fake_project))
    seen = _delegation(monkeypatch, summary="SUMMARY: Fixed the TypeError, gate green.")
    presenter = RecordingPresenter()

    scanned = self_heal({"action": "scan"}, _context())
    assert not scanned.failed and "TypeError" in scanned.text

    result = self_heal({"action": "fix", "target": "typeerror"}, ToolContext(presenter=presenter))

    assert not result.failed
    assert "attempt 1/2" in result.text
    assert "TypeError" in seen["launches"][0] and "src/muharraqi/demo.py" in seen["launches"][0]
    _settle()
    assert seen["relaunches"], "a confirmed fix must restart to apply"


def test_heal_refuses_the_third_attempt_on_the_same_error(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: _fake_traceback(fake_project))
    traces = heal_module._recent_tracebacks()
    signature = traces[0]["signature"]
    heal_module._record_heal(signature)
    heal_module._record_heal(signature)

    def must_not_delegate(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("loop protection must fire before Claude is called")

    monkeypatch.setattr(claude_code, "start_job", must_not_delegate)

    result = self_heal({"action": "fix", "target": signature}, _context())

    assert result.failed
    assert "keeps coming back" in result.text


def test_heal_check_reports_green_without_calling_claude(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: "")
    monkeypatch.setattr(heal_module, "_run_tests", lambda: (True, "all good"))
    seen = _delegation(monkeypatch)
    presenter = RecordingPresenter()

    result = self_heal({"action": "check"}, ToolContext(presenter=presenter))
    assert not result.failed and "background" in result.text

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not presenter.notices:
        time.sleep(0.01)
    assert any("every test passes" in note for note in presenter.notices)
    assert seen["launches"] == []


def test_heal_check_hands_red_tests_to_claude(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: "")
    red = "....F\nFAILED tests/test_demo.py::test_greet - AssertionError\n1 failed"
    monkeypatch.setattr(heal_module, "_run_tests", lambda: (False, red))
    seen = _delegation(monkeypatch, summary="SUMMARY: Fixed test_greet, gate green.")
    presenter = RecordingPresenter()

    self_heal({"action": "check"}, ToolContext(presenter=presenter))

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not seen["launches"]:
        time.sleep(0.01)
    assert "tests/test_demo.py::test_greet" in seen["launches"][0]
    assert "never weaken" in seen["launches"][0]
    _settle()
    assert seen["relaunches"]


def test_heal_only_heals_its_own_code(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = (
        'File "C:/other/muharraqi_copy/thing.py", line 2, in x\n'
        "ValueError: boom\n"
    )
    monkeypatch.setattr(heal_module, "_log_tail", lambda: outside)
    result = self_heal({"action": "fix", "target": "valueerror"}, _context())
    assert result.failed
    assert "outside" in result.text


# ── capabilities: learn / run / catalog ──────────────────────────────────────


def test_learning_from_a_page_saves_a_runnable_capability(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(learn_module, "_fetch_page", lambda url: "How to ping: run ping. " * 30)
    distilled = json.dumps(
        {"name": "ping_check", "description": "Ping a host.",
         "steps": ["open a terminal", "run ping"],
         "script": "import subprocess\nprint('pong')\n"}
    )
    monkeypatch.setattr(learn_module, "generate_text", lambda p: (f"```json\n{distilled}\n```", ""))

    result = learn_capability({"url": "https://example.com/guide"}, _context())

    assert not result.failed and "RUNNABLE" in result.text
    stored = capability_store.find("ping_check")
    assert stored is not None and stored.get("script") == "script.py"


def test_a_broken_generated_script_degrades_to_knowledge(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(learn_module, "_fetch_page", lambda url: "Some technique text. " * 30)
    distilled = json.dumps(
        {"name": "karak", "description": "Make karak.",
         "steps": ["boil", "add tea"], "script": "def broken(:\n"}
    )
    monkeypatch.setattr(learn_module, "generate_text", lambda p: (distilled, ""))

    result = learn_capability({"url": "https://example.com/karak"}, _context())

    assert not result.failed
    assert "did not compile" in result.text
    stored = capability_store.find("karak")
    assert stored is not None and "script" not in stored


def test_running_knowledge_recites_and_scripts_execute(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capability_store.save(
        "steps_only", description="d", kind="knowledge", steps=["one", "two"], source="s"
    )
    capability_store.save(
        "scripted", description="d", kind="script", steps=[], source="s",
        script="print('done')\n",
    )
    recited = capability_run({"name": "steps_only"}, _context())
    assert not recited.failed and "1. one; 2. two" in recited.text

    monkeypatch.setattr(
        caprun_module, "_run_script",
        lambda path, extra: subprocess.CompletedProcess("x", 0, stdout="done", stderr=""),
    )
    ran = capability_run({"name": "scripted"}, _context())
    assert not ran.failed and "done" in ran.text

    missing = capability_run({"name": "never_learned"}, _context())
    assert missing.failed and "not learned" in missing.text.lower()


def test_the_catalog_lists_what_was_learned(fake_project: Path) -> None:
    empty = capability_catalog({}, _context())
    assert "Nothing learned yet" in empty.text

    capability_store.save("thing", description="d", kind="knowledge", steps=["a"], source="s")
    listed = capability_catalog({}, _context())
    assert "thing (knowledge)" in listed.text


# ── skill_installer ──────────────────────────────────────────────────────────


def _build_skill(path: Path, *, manifest: dict | None, entry: str | None) -> Path:
    bundle = path / "demo.skill"
    with zipfile.ZipFile(bundle, "w") as archive:
        if manifest is not None:
            archive.writestr("skill.json", json.dumps(manifest))
        if entry is not None:
            archive.writestr("run.py", entry)
    return bundle


def test_a_valid_skill_bundle_installs_and_runs(
    fake_project: Path, tmp_path: Path
) -> None:
    bundle = _build_skill(
        tmp_path,
        manifest={"name": "hello skill", "description": "Says hi.",
                  "entry": "run.py", "steps": ["say hi"]},
        entry="print('hi from skill')\n",
    )
    result = skill_installer({"path": str(bundle)}, _context())
    assert not result.failed and "runnable" in result.text
    stored = capability_store.find("hello skill")
    assert stored is not None and stored["kind"] == "skill"


def test_a_bundle_with_a_broken_entry_is_refused_whole(
    fake_project: Path, tmp_path: Path
) -> None:
    bundle = _build_skill(
        tmp_path,
        manifest={"name": "bad skill", "entry": "run.py"},
        entry="def broken(:\n",
    )
    result = skill_installer({"path": str(bundle)}, _context())
    assert result.failed and "does not compile" in result.text
    assert capability_store.find("bad skill") is None


def test_a_bundle_without_a_manifest_is_refused(
    fake_project: Path, tmp_path: Path
) -> None:
    bundle = _build_skill(tmp_path, manifest=None, entry="print('x')\n")
    result = skill_installer({"path": str(bundle)}, _context())
    assert result.failed and "skill.json" in result.text


# ── self_expand ──────────────────────────────────────────────────────────────


def _fake_repo(monkeypatch: pytest.MonkeyPatch, files: dict[str, str]) -> None:
    def fake_clone(url: str, target: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            file = target / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content, encoding="utf-8")

    monkeypatch.setattr(expand_module, "_clone", fake_clone)


def test_expand_clones_then_briefs_claude_and_restarts(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_repo(monkeypatch, {"calc.py": "def add(a, b):\n    return a + b\n"})
    seen = _delegation(monkeypatch, summary="SUMMARY: Added ext_calc with tests, gate green.")
    presenter = RecordingPresenter()

    result = self_expand(
        {"repo": "someone/calc", "feature": "adding numbers"}, ToolContext(presenter=presenter)
    )

    assert not result.failed
    assert "Cloned calc" in result.text
    brief = seen["launches"][0]
    assert "https://github.com/someone/calc" in brief
    assert "ext_calc" in brief and "adding numbers" in brief
    assert "change NOTHING" in brief, "the brief must license an honest refusal"
    _settle()
    assert seen["relaunches"] == ["apply the ext_calc tool from calc"]


def test_expand_reuses_an_existing_clone(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = expand_module._repos_dir() / "calc"
    target.mkdir(parents=True)
    (target / "calc.py").write_text("x = 1\n", encoding="utf-8")

    def clone_must_not_run(url: str, target: Path) -> None:
        raise AssertionError("an existing clone must be reused")

    monkeypatch.setattr(expand_module, "_clone", clone_must_not_run)
    _delegation(monkeypatch)

    result = self_expand({"repo": "someone/calc"}, _context())
    assert not result.failed


def test_expand_reports_a_failed_clone_honestly(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def clone_fails(url: str, target: Path) -> None:
        raise RuntimeError("the clone failed: repository not found")

    monkeypatch.setattr(expand_module, "_clone", clone_fails)
    _delegation(monkeypatch)

    result = self_expand({"repo": "someone/missing"}, _context())
    assert result.failed
    assert "repository not found" in result.text


# ── feature_hub ──────────────────────────────────────────────────────────────


def test_the_hub_reports_live_grafted_learned_and_pending(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = ToolRegistry()
    for name in ("weather", "ext_calc"):
        registry.register(RegisteredTool(
            spec=ToolSpec(name=name, description="d"),
            handler=lambda a, c: ToolResult.ok("x"),
        ))
    monkeypatch.setattr(hub_module, "_registry", lambda: registry)

    pending_dir = fake_project / "src" / "muharraqi" / "tools" / "ext_pending"
    pending_dir.mkdir(parents=True)
    (pending_dir / "tool.py").write_text("# waiting\n", encoding="utf-8")
    capability_store.save("known", description="d", kind="knowledge", steps=["a"], source="s")

    result = feature_hub({}, _context())

    assert not result.failed
    assert "2 live tool(s)" in result.text
    assert "ext_calc" in result.text
    assert "WAITING FOR RESTART: ext_pending" in result.text

    pending_only = feature_hub({"detail": "pending"}, _context())
    assert "ext_pending" in pending_only.text
