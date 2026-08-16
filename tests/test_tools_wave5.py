"""Wave 5: the self-modification stack.

Everything dangerous runs against a FAKE project tree (the ``fake_project``
fixture patches the selfcode root seam) and a scratch data directory - the
real source is never touched, no model is called, nothing is cloned, and
nothing ever actually restarts.
"""

from __future__ import annotations

import json
import subprocess
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.core.tools import ToolResult, ToolSpec
from muharraqi.kernel.prompt import PromptContext, assemble
from muharraqi.tools import capability_store, selfcode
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
from muharraqi.tools.self_develop import tool as develop_module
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


def test_develop_improve_applies_a_generated_rewrite(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    new_body = "GREETING = 'improved'\n\n\ndef greet() -> str:\n    return GREETING\n"
    monkeypatch.setattr(develop_module, "generate_text", lambda prompt: (new_body, ""))

    result = self_develop(
        {"mode": "improve", "goal": "change the greeting", "path": "src/muharraqi/demo.py"},
        _context(),
    )

    assert not result.failed
    assert "not yet proven" in result.text
    assert "improved" in (fake_project / "src" / "muharraqi" / "demo.py").read_text("utf-8")


def test_develop_refuses_a_truncated_generation(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(develop_module, "generate_text", lambda prompt: ("x=1\n", ""))
    original = (fake_project / "src" / "muharraqi" / "demo.py").read_text("utf-8")

    result = self_develop(
        {"mode": "improve", "goal": "anything", "path": "src/muharraqi/demo.py"}, _context()
    )

    assert result.failed and "truncated" in result.text
    assert (fake_project / "src" / "muharraqi" / "demo.py").read_text("utf-8") == original


def test_develop_new_tool_lands_on_disk_and_flags_restart(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slice_source = (
        "from collections.abc import Mapping\n"
        "from typing import Any\n"
        "from muharraqi.core.tools import ToolResult\n"
        "from muharraqi.tools.context import ToolContext\n"
        "from muharraqi.tools.registry import tool\n\n"
        "_SCHEMA = {'type': 'OBJECT', 'properties': {'x': {'type': 'STRING'}}}\n\n"
        "@tool(name='dice', description='Roll.', parameters=_SCHEMA)\n"
        "def dice(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:\n"
        "    return ToolResult.ok('4')\n"
    )
    monkeypatch.setattr(develop_module, "generate_text", lambda prompt: (slice_source, ""))

    result = self_develop({"mode": "new_tool", "goal": "roll dice", "name": "dice"}, _context())

    assert not result.failed
    assert "NOT active until a restart" in result.text
    created = fake_project / "src" / "muharraqi" / "tools" / "dice" / "tool.py"
    assert created.is_file()


def test_develop_refuses_output_that_is_not_a_tool(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(develop_module, "generate_text", lambda p: ("print('hi')\n", ""))
    result = self_develop({"mode": "new_tool", "goal": "x", "name": "junk"}, _context())
    assert result.failed and "not a valid tool slice" in result.text
    assert not (fake_project / "src" / "muharraqi" / "tools" / "junk" / "tool.py").exists()


# ── self_heal ────────────────────────────────────────────────────────────────


def _fake_traceback(root: Path) -> str:
    file = root / "src" / "muharraqi" / "demo.py"
    return (
        "Traceback (most recent call last):\n"
        f'  File "{file}", line 4, in greet\n'
        "    return GREETING + 1\n"
        "TypeError: can only concatenate str (not \"int\") to str\n"
    )


def test_heal_scans_and_fixes_through_the_airlock(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: _fake_traceback(fake_project))
    fixed = "GREETING = 'hello'\n\n\ndef greet() -> str:\n    return GREETING\n"
    monkeypatch.setattr(heal_module, "generate_text", lambda prompt: (fixed, ""))

    scanned = self_heal({"action": "scan"}, _context())
    assert not scanned.failed and "TypeError" in scanned.text

    result = self_heal({"action": "fix", "target": "typeerror"}, _context())
    assert not result.failed
    assert "attempt 1/2" in result.text


def test_heal_refuses_the_third_attempt_on_the_same_error(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(heal_module, "_log_tail", lambda: _fake_traceback(fake_project))
    traces = heal_module._recent_tracebacks()
    signature = traces[0]["signature"]
    heal_module._record_heal(signature)
    heal_module._record_heal(signature)

    def must_not_generate(prompt: str) -> tuple[str, str]:
        raise AssertionError("loop protection must fire before generation")

    monkeypatch.setattr(heal_module, "generate_text", must_not_generate)

    result = self_heal({"action": "fix", "target": signature}, _context())

    assert result.failed
    assert "keeps coming back" in result.text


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


def test_expand_integrates_a_python_repo_as_an_ext_tool(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_repo(monkeypatch, {
        "calc.py": "def add(a, b):\n    return a + b\n\n\ndef _hidden():\n    pass\n",
        "README.md": "a calculator",
    })

    result = self_expand({"repo": "someone/calc"}, _context())

    assert not result.failed
    assert "restart" in result.text.lower()
    generated = fake_project / "src" / "muharraqi" / "tools" / "ext_calc" / "tool.py"
    assert generated.is_file()
    source = generated.read_text(encoding="utf-8")
    compile(source, str(generated), "exec")  # the template must produce real code
    assert "'add'" in source and "_hidden" not in source


def test_expand_rejects_a_repo_with_no_python(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_repo(monkeypatch, {"README.md": "no code here"})
    result = self_expand({"repo": "someone/docs"}, _context())
    assert result.failed
    assert "no Python" in result.text


def test_expand_rejects_a_repo_with_nothing_callable(
    fake_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_repo(monkeypatch, {"guts.py": "def _private():\n    pass\n"})
    result = self_expand({"repo": "someone/guts"}, _context())
    assert result.failed
    assert "no public functions" in result.text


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
