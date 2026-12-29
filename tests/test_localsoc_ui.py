"""Headless Streamlit UI verification for LocalSOC Analyst Console."""

from __future__ import annotations

from pathlib import Path

import pytest


def test_localsoc_streamlit_ui_renders_and_runs_core_workflows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_testing = pytest.importorskip("streamlit.testing.v1")
    app_path = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "muharraqi"
        / "adapters"
        / "streamlit_ui"
        / "app.py"
    )
    # Keep UI test deterministic, offline, and isolated from disk SQLite state.
    monkeypatch.setenv("LOCALSOC_OLLAMA_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("LOCALSOC_INMEMORY_STATE", "1")

    at = app_testing.AppTest.from_file(str(app_path), default_timeout=30)
    at.run()
    assert not at.exception, f"Initial Streamlit render failed: {at.exception}"

    # Verify all 8 LocalSOC v4.0 analyst tabs exist.
    assert len(at.tabs) == 8

    # Click primary action buttons across core and LocalSOC v4.0 tabs.
    button_labels = [b.label for b in at.button]
    for target in (
        "تشغيل خط الفرز الكامل (Replay & Triage)",
        "تشغيل المقارنة: النسخة العادية vs المحصّنة",
        "تشغيل التقييم وحساب جداول النتائج",
        "تحميل حزمة تهديدات متعددة الأنظمة (Windows + Server + Linux)",
        "تشغيل التحكيم الجدلي (Prosecutor vs. Skeptic)",
    ):
        assert target in button_labels, f"Missing UI button {target!r}; found {button_labels}"
        btn = next(b for b in at.button if b.label == target)
        btn.click().run()
        assert not at.exception, f"Button {target!r} raised exception: {at.exception}"

    assert "last_replay" in at.session_state
    assert len(at.session_state["last_replay"]["results"]) > 0
    assert "last_injection_demo" in at.session_state
    assert "last_eval_results" in at.session_state
    assert len(at.session_state["last_eval_results"]) >= 3
    assert "v4_intel_alerts" in at.session_state
    assert len(at.session_state["v4_intel_alerts"]) > 0
    assert "v4_last_dialectical" in at.session_state
