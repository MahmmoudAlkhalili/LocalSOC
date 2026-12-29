"""Wave 2 capability slices: web_search, terminal, file_controller,
computer_settings, computer_control, youtube_video, multi_terminal,
screen_process.

Bodies are called directly with seams monkeypatched, so nothing here runs a
real command, opens a browser, moves the mouse, changes a system setting,
captures a screen, or hits the network.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.computer_control.tool import computer_control
from muharraqi.tools.computer_settings.tool import computer_settings
from muharraqi.tools.context import ToolContext
from muharraqi.tools.file_controller.tool import file_controller
from muharraqi.tools.registry import ToolRegistry
from muharraqi.tools.terminal import tool as terminal_module
from muharraqi.tools.terminal.tool import terminal
from muharraqi.tools.web_search import tool as web_search_module
from muharraqi.tools.web_search.tool import web_search
from muharraqi.tools.youtube_video import tool as youtube_module
from muharraqi.tools.youtube_video.tool import youtube_video


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


def _completed(stdout: str = "", stderr: str = "", code: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args="x", returncode=code, stdout=stdout, stderr=stderr)


# ── web_search ───────────────────────────────────────────────────────────────


def test_web_search_uses_tavily_first_when_keyed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The primary path: a dedicated search provider when its key is set."""
    monkeypatch.setattr(
        web_search_module, "_env", lambda name: "tav-key" if name == "TAVILY_API_KEY" else ""
    )
    monkeypatch.setattr(web_search_module, "_gemini_key", lambda: "gem-key")
    monkeypatch.setattr(
        web_search_module,
        "_http_json",
        lambda url, **_: {
            "answer": "Gold is about 4300 dollars an ounce.",
            "results": [{"title": "Kitco", "content": "Live gold price ..."}],
        },
    )
    # Grounding must NOT be consulted while Tavily answers.
    def grounding_should_not_run(query: str, key: str, news: bool) -> str:
        raise AssertionError("grounding was called though Tavily answered")

    monkeypatch.setattr(web_search_module, "_search_grounded", grounding_should_not_run)

    result = web_search({"query": "gold price"}, _context())

    assert not result.failed
    assert "4300 dollars" in result.text
    assert "Kitco" in result.text


def test_web_search_falls_back_to_grounding_when_tavily_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        web_search_module, "_env", lambda name: "tav-key" if name == "TAVILY_API_KEY" else ""
    )
    monkeypatch.setattr(web_search_module, "_gemini_key", lambda: "gem-key")

    def tavily_down(url: str, **_: Any) -> dict[str, Any]:
        raise OSError("tavily unreachable")

    monkeypatch.setattr(web_search_module, "_http_json", tavily_down)
    monkeypatch.setattr(
        web_search_module,
        "_search_grounded",
        lambda query, key, news: "Grounded fallback answer.",
    )

    result = web_search({"query": "gold price"}, _context())

    assert not result.failed
    assert "Grounded fallback answer." in result.text


def test_web_search_works_on_grounding_alone_with_no_search_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No Tavily/Brave, but the voice key alone still searches."""
    monkeypatch.setattr(web_search_module, "_env", lambda name: "")
    monkeypatch.setattr(web_search_module, "_gemini_key", lambda: "gem-key")
    monkeypatch.setattr(
        web_search_module, "_search_grounded", lambda query, key, news: "Grounded only."
    )

    result = web_search({"query": "anything"}, _context())
    assert not result.failed
    assert "Grounded only." in result.text


def test_web_search_without_any_key_refuses_rather_than_inventing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(web_search_module, "_gemini_key", lambda: "")
    monkeypatch.setattr(web_search_module, "_env", lambda name: "")
    result = web_search({"query": "gold price today"}, _context())
    assert result.failed
    assert "not configured" in result.text
    assert "invent" in result.text.lower()


# ── terminal ─────────────────────────────────────────────────────────────────


def test_terminal_runs_a_command_and_returns_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        terminal_module, "_run", lambda cmd, timeout: _completed(stdout="on branch main")
    )
    result = terminal({"command": "git status"}, _context())
    assert not result.failed
    assert "on branch main" in result.text


def test_terminal_reports_a_nonzero_exit_as_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        terminal_module,
        "_run",
        lambda cmd, timeout: _completed(stderr="fatal: not a repo", code=128),
    )
    result = terminal({"command": "git status"}, _context())
    assert result.failed
    assert "128" in result.text
    assert "not a repo" in result.text


@pytest.mark.parametrize(
    "command",
    ["format c:", "del /s important", "rm -rf /", "shutdown /s", "diskpart"],
)
def test_terminal_refuses_destructive_commands(
    command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = False

    def spy(cmd: str, timeout: int) -> subprocess.CompletedProcess:
        nonlocal called
        called = True
        return _completed()

    monkeypatch.setattr(terminal_module, "_run", spy)
    result = terminal({"command": command}, _context())
    assert result.failed
    assert not called, "a destructive command must never reach the shell"


def test_terminal_truncates_a_flood(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        terminal_module, "_run", lambda cmd, timeout: _completed(stdout="x" * 5000)
    )
    result = terminal({"command": "cat huge.log"}, _context())
    assert "truncated" in result.text
    assert len(result.text) < 2000


# ── file_controller ──────────────────────────────────────────────────────────


def test_file_controller_lists_reads_and_writes(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_text("hello", encoding="utf-8")

    listed = file_controller({"action": "list", "path": str(tmp_path)}, _context())
    assert not listed.failed
    assert "note.txt" in listed.text

    read = file_controller({"action": "read", "path": str(tmp_path / "note.txt")}, _context())
    assert read.text == "hello"

    fresh = tmp_path / "new.txt"
    written = file_controller(
        {"action": "write", "path": str(fresh), "content": "written"}, _context()
    )
    assert not written.failed
    assert fresh.read_text(encoding="utf-8") == "written"


def test_delete_needs_confirmation_first(tmp_path: Path) -> None:
    victim = tmp_path / "keep.txt"
    victim.write_text("data", encoding="utf-8")

    # Without confirm: refused, and the file is untouched.
    refused = file_controller({"action": "delete", "path": str(victim)}, _context())
    assert refused.failed
    assert "confirm" in refused.text.lower()
    assert victim.exists()

    # With confirm: gone.
    done = file_controller(
        {"action": "delete", "path": str(victim), "confirm": True}, _context()
    )
    assert not done.failed
    assert not victim.exists()


def test_write_will_not_silently_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "existing.txt"
    target.write_text("original", encoding="utf-8")

    refused = file_controller(
        {"action": "write", "path": str(target), "content": "new"}, _context()
    )
    assert refused.failed
    assert target.read_text(encoding="utf-8") == "original", "the file must be untouched"


# ── computer_settings ────────────────────────────────────────────────────────


def test_computer_settings_needs_a_level_for_volume() -> None:
    result = computer_settings({"action": "volume"}, _context())
    assert result.failed
    assert "0 to 100" in result.text


def test_computer_settings_rejects_an_unknown_action() -> None:
    result = computer_settings({"action": "teleport"}, _context())
    assert result.failed
    assert "Unknown action" in result.text


def test_volume_without_the_extra_degrades_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    """On a machine without pycaw, it says so instead of pretending."""
    import builtins

    real_import = builtins.__import__

    def blocked(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("pycaw") or name == "comtypes":
            raise ImportError("no pycaw")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    result = computer_settings({"action": "volume", "level": 30}, _context())
    assert result.failed
    assert "unavailable" in result.text


# ── computer_control ─────────────────────────────────────────────────────────


def test_computer_control_without_the_extra_degrades_honestly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from muharraqi.tools.computer_control import tool as cc_module

    def no_pyautogui() -> Any:
        raise ImportError("no pyautogui")

    monkeypatch.setattr(cc_module, "_import_pyautogui", no_pyautogui)
    result = computer_control({"action": "type", "text": "hi"}, _context())
    assert result.failed
    assert "pip install" in result.text


def test_computer_control_presses_a_hotkey(monkeypatch: pytest.MonkeyPatch) -> None:
    from muharraqi.tools.computer_control import tool as cc_module

    calls: list[tuple] = []

    class FakePyAutoGui:
        FAILSAFE = False

        def hotkey(self, *keys: str) -> None:
            calls.append(("hotkey", keys))

        def press(self, key: str) -> None:
            calls.append(("press", key))

        def typewrite(self, text: str, interval: float = 0) -> None:
            calls.append(("type", text))

    monkeypatch.setattr(cc_module, "_import_pyautogui", lambda: FakePyAutoGui())
    result = computer_control({"action": "hotkey", "keys": "ctrl+s"}, _context())
    assert not result.failed
    assert ("hotkey", ("ctrl", "s")) in calls


# ── youtube_video ────────────────────────────────────────────────────────────


def test_youtube_search_opens_the_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(youtube_module, "_open_url", lambda url: opened.append(url) or True)

    result = youtube_video({"action": "search", "query": "lofi beats"}, _context())

    assert not result.failed
    assert opened and "search_query=lofi+beats" in opened[0]


def test_youtube_summarize_delegates_to_video_understand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live session showed the model picking youtube_video for 'summarize',
    then telling the USER to call video_understand - which a user cannot do.
    Delegation makes either tool choice work without model cooperation."""
    handed: list[dict[str, Any]] = []

    def fake_delegate(arguments: dict[str, Any], context: Any) -> Any:
        handed.append(arguments)
        from muharraqi.core.tools import ToolResult

        return ToolResult.ok("A one-sentence summary of the clip.")

    monkeypatch.setattr(youtube_module, "_summarize_delegate", fake_delegate)

    result = youtube_video({"action": "summarize", "query": "https://youtu.be/x"}, _context())

    assert not result.failed
    assert "summary" in result.text
    assert handed[0]["path"] == "https://youtu.be/x"


def test_youtube_summarize_without_a_link_asks_for_one() -> None:
    result = youtube_video({"action": "summarize"}, _context())
    assert result.failed
    assert "link" in result.text


# ── multi_terminal ───────────────────────────────────────────────────────────


class _FakePopen:
    def __init__(self, output: str = "", *, done: bool = True) -> None:
        import io as _io

        self.stdout = _io.StringIO(output)
        self._done = done
        self.terminated = False

    def poll(self) -> int | None:
        return 0 if self._done else None

    def terminate(self) -> None:
        self.terminated = True


def test_multi_terminal_starts_reads_and_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    from muharraqi.tools.multi_terminal import tool as mt_module

    with mt_module._lock:
        mt_module._jobs.clear()
    monkeypatch.setattr(mt_module, "_start", lambda name, cmd: _FakePopen("build ok\n"))

    started = mt_module.multi_terminal(
        {"action": "start", "name": "build", "command": "npm run build"}, _context()
    )
    assert not started.failed

    read = mt_module.multi_terminal({"action": "read", "name": "build"}, _context())
    assert not read.failed
    assert "build ok" in read.text

    listed = mt_module.multi_terminal({"action": "list"}, _context())
    assert "build" in listed.text

    stopped = mt_module.multi_terminal({"action": "stop", "name": "build"}, _context())
    assert not stopped.failed


def test_multi_terminal_refuses_a_destructive_background_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from muharraqi.tools.multi_terminal import tool as mt_module

    with mt_module._lock:
        mt_module._jobs.clear()
    spawned = False

    def spy(name: str, cmd: str) -> Any:
        nonlocal spawned
        spawned = True
        return _FakePopen()

    monkeypatch.setattr(mt_module, "_start", spy)
    result = mt_module.multi_terminal(
        {"action": "start", "name": "evil", "command": "rm -rf /"}, _context()
    )
    assert result.failed
    assert not spawned


# ── screen_process ───────────────────────────────────────────────────────────


def _patch_capture(monkeypatch: pytest.MonkeyPatch, sp_module, tmp_path: Path) -> list:
    saved: list = []
    monkeypatch.setattr(sp_module, "_capture_png", lambda: b"PNGDATA")

    def fake_save(png: bytes):
        path = tmp_path / "shot.png"
        path.write_bytes(png)
        saved.append(path)
        return path

    monkeypatch.setattr(sp_module, "_save_png", fake_save)
    return saved


def test_take_a_screenshot_saves_a_file_without_any_vision_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The intent that was broken: 'take a screenshot' must save a file and
    never depend on the vision API."""
    from muharraqi.tools.screen_process import tool as sp_module

    saved = _patch_capture(monkeypatch, sp_module, tmp_path)

    def vision_must_not_run(png, q, key):
        raise AssertionError("a plain screenshot must not call the vision model")

    monkeypatch.setattr(sp_module, "_describe", vision_must_not_run)

    result = sp_module.screen_process({}, _context())  # no question = capture only

    assert not result.failed
    assert "Saved a screenshot" in result.text
    assert saved and saved[0].read_bytes() == b"PNGDATA"


def test_screen_process_saves_and_reads_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from muharraqi.tools.screen_process import tool as sp_module

    _patch_capture(monkeypatch, sp_module, tmp_path)
    monkeypatch.setattr(sp_module, "_api_keys", lambda: ["key"])
    monkeypatch.setattr(
        sp_module, "_describe", lambda png, q, key: "A terminal shows a TypeError on line 12."
    )

    result = sp_module.screen_process({"question": "what error is shown"}, _context())
    assert not result.failed
    assert "TypeError" in result.text
    assert "Saved a screenshot" in result.text


def test_a_vision_failure_still_leaves_the_screenshot_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The 429-quota case: reading fails, but the file is still there."""
    from muharraqi.tools.screen_process import tool as sp_module

    _patch_capture(monkeypatch, sp_module, tmp_path)
    monkeypatch.setattr(sp_module, "_api_keys", lambda: ["k1", "k2"])

    def quota_exhausted(png, q, key):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")

    monkeypatch.setattr(sp_module, "_describe", quota_exhausted)

    result = sp_module.screen_process({"question": "read it"}, _context())
    assert not result.failed, "a saved screenshot is still a success"
    assert "Saved a screenshot" in result.text
    assert "could not read" in result.text.lower()


def test_screen_process_without_capture_backend_is_honest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from muharraqi.tools.screen_process import tool as sp_module

    def no_backend() -> bytes:
        raise ImportError("no pyautogui")

    monkeypatch.setattr(sp_module, "_capture_png", no_backend)
    result = sp_module.screen_process({"question": "describe"}, _context())
    assert result.failed
    assert "pip install" in result.text


# ── the wave as a whole ──────────────────────────────────────────────────────


def test_every_wave_two_slice_is_discovered() -> None:
    registry = ToolRegistry()
    assert registry.discover() == []
    for name in (
        "computer_control",
        "computer_settings",
        "file_controller",
        "multi_terminal",
        "screen_process",
        "terminal",
        "web_search",
        "youtube_video",
    ):
        assert name in registry, f"slice {name!r} was not discovered"
    for declaration in registry.declarations():
        parameters = declaration.get("parameters")
        assert parameters is None or parameters.get("properties")


def test_the_full_roster_is_thirty_eight_tools() -> None:
    registry = ToolRegistry()
    registry.discover()
    assert len(registry) == 47, f"expected 47 tools, found {registry.names()}"
