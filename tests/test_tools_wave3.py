"""Wave 3 capability slices: second_mind, manage_monitor, video_understand,
file_processor, code_helper, browser_control.

Bodies are called directly with seams monkeypatched, so nothing here launches
a browser, calls a vision model, or touches a real display. The second-mind
vault is real - it is plain files - but pointed at a scratch directory.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.memory import vault
from muharraqi.tools.browser_control import tool as browser_module
from muharraqi.tools.browser_control.tool import browser_control
from muharraqi.tools.code_helper import tool as code_module
from muharraqi.tools.code_helper.tool import code_helper
from muharraqi.tools.context import ToolContext
from muharraqi.tools.file_processor import tool as filep_module
from muharraqi.tools.file_processor.tool import file_processor
from muharraqi.tools.manage_monitor import tool as monitor_module
from muharraqi.tools.manage_monitor.tool import manage_monitor
from muharraqi.tools.registry import ToolRegistry
from muharraqi.tools.second_mind.tool import second_mind
from muharraqi.tools.video_understand import tool as video_module
from muharraqi.tools.video_understand.tool import video_understand


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


# ── the vault (second mind's store) ──────────────────────────────────────────


def test_ingested_knowledge_is_recalled_by_keyword(tmp_path: Path) -> None:
    vault.ingest("The router password is behind the fridge.", title="router", root=tmp_path)
    vault.ingest("Karak needs cardamom and evaporated milk.", title="karak", root=tmp_path)

    found = vault.recall("where is the router password", root=tmp_path)

    assert found
    assert found[0]["title"] == "router"
    assert "fridge" in found[0]["snippet"]


def test_arabic_recall_crosses_the_definite_article(tmp_path: Path) -> None:
    """«الكاميرا» stored, «كاميرا» asked - both sides normalise and meet."""
    vault.ingest("اشترى أحمد الكاميرا الجديدة من الدانة مول", title="الكاميرا", root=tmp_path)

    found = vault.recall("كاميرا", root=tmp_path)

    assert found, "the bare word must find the note stored with the article"
    assert "كاميرا" in found[0]["snippet"]


def test_a_lost_index_is_rebuilt_from_the_notes(tmp_path: Path) -> None:
    vault.ingest("Muharraq is the old capital of Bahrain.", title="muharraq", root=tmp_path)
    (tmp_path / "state" / "second_mind" / "index.json").unlink()

    found = vault.recall("capital of Bahrain", root=tmp_path)

    assert found, "notes on disk are the truth; the index is only an accelerator"


def test_the_same_origin_updates_in_place(tmp_path: Path) -> None:
    vault.ingest("version one", title="doc", origin="file://x", root=tmp_path)
    vault.ingest("version two", title="doc", origin="file://x", root=tmp_path)

    assert vault.status(root=tmp_path)["notes"] == 1
    found = vault.recall("version", root=tmp_path)
    assert "version two" in found[0]["snippet"]


def test_the_tool_stores_recalls_and_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))

    stored = second_mind({"action": "remember", "text": "The gate code is 4471."}, _context())
    assert not stored.failed

    recalled = second_mind({"action": "recall", "text": "gate code"}, _context())
    assert not recalled.failed
    assert "4471" in recalled.text

    status = second_mind({"action": "status"}, _context())
    assert "1 note" in status.text


def test_recall_of_the_unknown_is_honest_not_invented(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    result = second_mind({"action": "recall", "text": "quantum submarines"}, _context())
    assert not result.failed
    assert "will not invent" in result.text


def test_remembering_nothing_fails_plainly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))
    result = second_mind({"action": "remember"}, _context())
    assert result.failed


# ── manage_monitor ───────────────────────────────────────────────────────────


def test_monitor_off_and_on_route_to_the_power_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []
    monkeypatch.setattr(monitor_module, "_set_power", lambda *, on: calls.append(on))

    off = manage_monitor({"action": "off"}, _context())
    woken = manage_monitor({"action": "on"}, _context())

    assert calls == [False, True]
    assert not off.failed and "off" in off.text.lower()
    assert not woken.failed and "awake" in woken.text.lower()


def test_brightness_clamps_and_resolves_the_monitor_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    applied: list[tuple[int, Any]] = []
    monkeypatch.setattr(
        monitor_module, "_set_brightness", lambda level, display: applied.append((level, display))
    )

    result = manage_monitor({"action": "brightness", "level": 250, "monitor": "2"}, _context())

    assert not result.failed
    assert applied == [(100, 1)], "human '2' is backend index 1; 250 clamps to 100"


def test_brightness_without_a_level_asks_for_one(monkeypatch: pytest.MonkeyPatch) -> None:
    result = manage_monitor({"action": "brightness"}, _context())
    assert result.failed
    assert "0 and 100" in result.text


def test_missing_backend_degrades_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_backend(level: int, display: Any) -> None:
        raise ImportError("screen_brightness_control")

    monkeypatch.setattr(monitor_module, "_set_brightness", no_backend)
    result = manage_monitor({"action": "brightness", "level": 50}, _context())
    assert result.failed
    assert "pip install" in result.text


def test_status_lists_monitors_with_brightness(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(monitor_module, "_list_monitors", lambda: ["Dell U27", "Laptop"])
    monkeypatch.setattr(monitor_module, "_get_brightness", lambda display: [70])

    result = manage_monitor({"action": "status"}, _context())

    assert not result.failed
    assert "Dell U27" in result.text
    assert "70%" in result.text


# ── video_understand ─────────────────────────────────────────────────────────


def test_video_answers_through_the_vision_seam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clip = tmp_path / "clip.mp4"
    clip.write_bytes(b"fake video bytes")
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["key-1"])
    monkeypatch.setattr(
        video_module,
        "_ask_media",
        lambda path, mime, question, key: f"A cat jumps. (asked: {question})",
    )

    result = video_understand({"path": str(clip), "question": "what happens?"}, _context())

    assert not result.failed
    assert "A cat jumps." in result.text


def test_video_rotates_to_the_next_key_on_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clip = tmp_path / "clip.mp4"
    clip.write_bytes(b"x")
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["dead", "alive"])

    def flaky(path: Path, mime: str, question: str, key: str) -> str:
        if key == "dead":
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return "Answer from the second key."

    monkeypatch.setattr(video_module, "_ask_media", flaky)

    result = video_understand({"path": str(clip)}, _context())

    assert not result.failed
    assert "second key" in result.text


def test_a_document_is_redirected_to_file_processor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["test-key"])
    doc = tmp_path / "notes.txt"
    doc.write_text("text", encoding="utf-8")
    result = video_understand({"path": str(doc)}, _context())
    assert result.failed
    assert "file_processor" in result.text


def test_a_missing_clip_is_a_plain_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["test-key"])
    result = video_understand({"path": "no-such-clip.mp4"}, _context())
    assert result.failed
    assert "could not find" in result.text.lower()


def test_video_without_a_key_refuses_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clip = tmp_path / "clip.mp4"
    clip.write_bytes(b"x")
    monkeypatch.setattr(video_module, "_api_keys", lambda: [])
    result = video_understand({"path": str(clip)}, _context())
    assert result.failed
    assert "GEMINI_API_KEY" in result.text


def test_a_youtube_link_goes_straight_to_gemini_without_downloading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["key-1"])
    monkeypatch.setattr(
        video_module, "_ask_youtube", lambda url, question, key: f"Summary of {url}."
    )

    def download_must_not_run(url: str) -> Path:
        raise AssertionError("a YouTube link must never be downloaded")

    monkeypatch.setattr(video_module, "_download", download_must_not_run)

    result = video_understand(
        {"path": "https://www.youtube.com/watch?v=abc123", "question": "summary"},
        _context(),
    )

    assert not result.failed
    assert "Summary of https://www.youtube.com/watch?v=abc123." in result.text


def test_another_platform_link_is_downloaded_then_watched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetched = tmp_path / "tiktok_clip.mp4"
    fetched.write_bytes(b"video bytes")
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["key-1"])
    monkeypatch.setattr(video_module, "_download", lambda url: fetched)
    monkeypatch.setattr(
        video_module,
        "_ask_media",
        lambda path, mime, question, key: f"Watched {path.name} as {mime}.",
    )

    result = video_understand({"path": "https://www.tiktok.com/@x/video/1"}, _context())

    assert not result.failed
    assert "Watched tiktok_clip.mp4 as video/mp4." in result.text


def test_a_broken_extractor_is_explained_not_garbled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TikTok periodically breaks yt-dlp's extractor (seen live 2026-08-14:
    'Unable to extract universal data for rehydration'). The user must hear
    what that means, not a truncated stack of an upstream bug-report URL."""
    import subprocess as sp

    def fake_run(*args: Any, **kwargs: Any) -> sp.CompletedProcess:
        return sp.CompletedProcess(
            args="yt-dlp", returncode=1, stdout="",
            stderr="ERROR: [TikTok] 123: Unable to extract universal data for "
            "rehydration; please report this issue on https://github.com/...",
        )

    monkeypatch.setattr(video_module.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError) as caught:
        video_module._download("https://www.tiktok.com/@x/video/123")

    assert "blocking the downloader" in str(caught.value)
    assert "github" not in str(caught.value).lower()


def test_a_private_link_fails_with_the_downloader_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(video_module, "_api_keys", lambda: ["key-1"])

    def login_walled(url: str) -> Path:
        raise RuntimeError(
            "that link needs a login or is private - I can only watch public videos"
        )

    monkeypatch.setattr(video_module, "_download", login_walled)

    result = video_understand({"path": "https://instagram.com/reel/x"}, _context())

    assert result.failed
    assert "needs a login" in result.text


# ── file_processor ───────────────────────────────────────────────────────────


def test_a_short_text_file_is_read_back_without_a_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    note = tmp_path / "note.txt"
    note.write_text("Buy cardamom for the karak.", encoding="utf-8")

    def must_not_run(*args: Any, **kwargs: Any) -> tuple[str, str]:
        raise AssertionError("the model was consulted for a short read")

    monkeypatch.setattr(filep_module, "generate_text", must_not_run)

    result = file_processor({"path": str(note)}, _context())

    assert not result.failed
    assert "cardamom" in result.text


def test_a_question_goes_through_the_model_seam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    note = tmp_path / "report.txt"
    note.write_text("Revenue was 5000 dinars in July." * 100, encoding="utf-8")
    monkeypatch.setattr(filep_module, "has_any_key", lambda: True)
    monkeypatch.setattr(
        filep_module, "generate_text", lambda prompt: ("Revenue was 5000 dinars.", "")
    )

    result = file_processor({"path": str(note), "question": "revenue?"}, _context())

    assert not result.failed
    assert "5000 dinars" in result.text


def test_an_unreadable_format_names_what_it_can_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "setup.exe"
    exe.write_bytes(b"MZ")
    result = file_processor({"path": str(exe)}, _context())
    assert result.failed
    assert "PDF" in result.text


def test_a_missing_pdf_library_names_its_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pdf = tmp_path / "paper.pdf"
    pdf.write_bytes(b"%PDF-fake")

    def no_lib(path: Path) -> str:
        raise ImportError("pypdf")

    monkeypatch.setattr(filep_module, "_extract_pdf", no_lib)
    result = file_processor({"path": str(pdf)}, _context())
    assert result.failed
    assert ".[files]" in result.text


def test_a_long_file_without_a_key_returns_its_real_beginning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    note = tmp_path / "long.txt"
    note.write_text("The opening sentence. " + "filler " * 500, encoding="utf-8")
    monkeypatch.setattr(filep_module, "has_any_key", lambda: False)

    result = file_processor({"path": str(note)}, _context())

    assert not result.failed
    assert "The opening sentence." in result.text
    assert "not configured" in result.text


# ── code_helper ──────────────────────────────────────────────────────────────


def test_write_saves_generated_code_with_fences_stripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        code_module, "generate_text", lambda prompt: ("```python\nprint('hi')\n```", "")
    )
    target = tmp_path / "hello.py"

    result = code_helper(
        {"action": "write", "description": "say hi", "path": str(target)}, _context()
    )

    assert not result.failed
    assert target.read_text(encoding="utf-8") == "print('hi')\n"


def test_write_never_overwrites_an_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(code_module, "generate_text", lambda prompt: ("new = True", ""))
    target = tmp_path / "script.py"
    target.write_text("original = True", encoding="utf-8")

    result = code_helper(
        {"action": "write", "description": "x", "path": str(target)}, _context()
    )

    assert not result.failed
    assert target.read_text(encoding="utf-8") == "original = True", "original untouched"
    assert (tmp_path / "script_2.py").is_file()


def test_fix_writes_a_sibling_and_never_touches_the_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(code_module, "generate_text", lambda prompt: ("fixed = True", ""))
    broken = tmp_path / "broken.py"
    broken.write_text("bugged = True", encoding="utf-8")

    result = code_helper({"action": "fix", "path": str(broken)}, _context())

    assert not result.failed
    assert broken.read_text(encoding="utf-8") == "bugged = True"
    assert (tmp_path / "broken_fixed.py").read_text(encoding="utf-8") == "fixed = True\n"


def test_explain_answers_from_the_seam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        code_module, "generate_text", lambda prompt: ("It prints a greeting.", "")
    )
    source = tmp_path / "app.py"
    source.write_text("print('hello')", encoding="utf-8")

    result = code_helper({"action": "explain", "path": str(source)}, _context())

    assert not result.failed
    assert "greeting" in result.text


def test_code_without_a_key_refuses_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    from muharraqi.tools.api_pool import NO_KEY_ERROR

    monkeypatch.setattr(code_module, "generate_text", lambda prompt: ("", NO_KEY_ERROR))
    result = code_helper({"action": "write", "description": "anything"}, _context())
    assert result.failed
    assert "No Gemini or Groq key" in result.text


# ── browser_control ──────────────────────────────────────────────────────────


def test_urls_are_normalised_the_way_people_speak() -> None:
    assert browser_module._normalize_url("ebay") == "https://ebay.com"
    assert browser_module._normalize_url("ebay.com") == "https://ebay.com"
    assert browser_module._normalize_url("https://x.com/a") == "https://x.com/a"


def test_actions_route_through_the_worker_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, dict[str, str]]] = []

    def fake_submit(action: str, args: dict[str, str]) -> tuple[bool, str]:
        sent.append((action, args))
        return True, "Opened https://ebay.com."

    monkeypatch.setattr(browser_module, "_submit", fake_submit)

    result = browser_control({"action": "open", "target": "ebay"}, _context())

    assert not result.failed
    assert sent == [("open", {"target": "ebay", "text": "", "submit": ""})]


def test_a_worker_refusal_becomes_an_honest_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        browser_module, "_submit", lambda action, args: (False, "The browser is not open yet.")
    )
    result = browser_control({"action": "read"}, _context())
    assert result.failed
    assert "not open" in result.text


def test_type_with_submit_flag_is_coerced(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, str]] = []
    monkeypatch.setattr(
        browser_module,
        "_submit",
        lambda action, args: (sent.append(args), (True, "Typed."))[1],
    )
    browser_control(
        {"action": "type", "text": "laptops", "submit": True}, _context()
    )
    assert sent[0]["submit"] == "yes"


def test_page_text_is_tidied_and_capped() -> None:
    messy = "word   word\n\n\n\nnext " + "x" * 5000
    tidy = browser_module._tidy(messy)
    assert "word word" in tidy
    assert len(tidy) < 4000
    assert "continues" in tidy


# ── the wave as a whole ──────────────────────────────────────────────────────


def test_every_wave_three_slice_is_discovered() -> None:
    registry = ToolRegistry()
    assert registry.discover() == []
    for name in (
        "browser_control",
        "code_helper",
        "file_processor",
        "manage_monitor",
        "second_mind",
        "video_understand",
    ):
        assert name in registry, f"slice {name!r} was not discovered"
    for declaration in registry.declarations():
        parameters = declaration.get("parameters")
        assert parameters is None or parameters.get("properties")
