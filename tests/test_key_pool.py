"""The shared key pool: one discovery module, one text-generation fallback
chain. Environments and providers are faked; nothing here touches the network
or the real .env.
"""

from __future__ import annotations

import pytest

from muharraqi.config import keys as keys_module
from muharraqi.tools import api_pool


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """generate_text records which provider answered (for the dashboard);
    a test's fake success must write that into a scratch root, never the
    real data/ directory."""
    monkeypatch.setenv("MUHARRAQI_DATA_DIR", str(tmp_path))


# ── key discovery ────────────────────────────────────────────────────────────


def test_gemini_keys_keep_order_and_drop_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        keys_module,
        "_environment",
        lambda: {
            "GEMINI_API_KEY": "primary",
            "MUHARRAQI_GEMINI_API_KEYS": " spare1, primary ,spare2,, ",
        },
    )
    found = keys_module.gemini_keys()
    assert found[0] == "primary", "the primary key must stay first"
    assert found.count("primary") == 1, "duplicates must collapse"
    assert "spare1" in found and "spare2" in found


def test_groq_keys_read_primary_then_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        keys_module,
        "_environment",
        lambda: {"GROQ_API_KEY": "g0", "MUHARRAQI_GROQ_API_KEYS": "g1,g2"},
    )
    assert keys_module.groq_keys() == ["g0", "g1", "g2"]


def test_an_empty_environment_yields_no_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keys_module, "_environment", dict)
    assert keys_module.gemini_keys() == []
    assert keys_module.groq_keys() == []


# ── the generation fallback chain ────────────────────────────────────────────


def test_the_second_gemini_key_answers_when_the_first_hits_quota(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_pool, "gemini_keys", lambda: ["dead", "alive"])
    monkeypatch.setattr(api_pool, "groq_keys", lambda: [])

    def flaky(prompt: str, key: str) -> str:
        if key == "dead":
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return "answer from key two"

    monkeypatch.setattr(api_pool, "_gemini_generate", flaky)

    answer, error = api_pool.generate_text("hi")

    assert answer == "answer from key two"
    assert error == ""


def test_groq_catches_what_every_gemini_key_drops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_pool, "gemini_keys", lambda: ["dead1", "dead2"])
    monkeypatch.setattr(api_pool, "groq_keys", lambda: ["groq-key"])

    def all_dead(prompt: str, key: str) -> str:
        raise RuntimeError("429 quota")

    monkeypatch.setattr(api_pool, "_gemini_generate", all_dead)
    monkeypatch.setattr(api_pool, "_groq_generate", lambda prompt, key: "groq answer")

    answer, error = api_pool.generate_text("hi")

    assert answer == "groq answer"
    assert error == ""


def test_a_missing_gemini_sdk_skips_straight_to_groq(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Groq needs nothing but the standard library, so it must still answer."""
    monkeypatch.setattr(api_pool, "gemini_keys", lambda: ["k1", "k2"])
    monkeypatch.setattr(api_pool, "groq_keys", lambda: ["groq-key"])
    attempts: list[str] = []

    def no_sdk(prompt: str, key: str) -> str:
        attempts.append(key)
        raise ImportError("google-genai")

    monkeypatch.setattr(api_pool, "_gemini_generate", no_sdk)
    monkeypatch.setattr(api_pool, "_groq_generate", lambda prompt, key: "groq answer")

    answer, _error = api_pool.generate_text("hi")

    assert answer == "groq answer"
    assert attempts == ["k1"], "one missing SDK means every Gemini key is skipped"


def test_no_keys_at_all_is_an_honest_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_pool, "gemini_keys", lambda: [])
    monkeypatch.setattr(api_pool, "groq_keys", lambda: [])

    answer, error = api_pool.generate_text("hi")

    assert answer == ""
    assert "No Gemini or Groq key" in error
    assert not api_pool.has_any_key()


def test_every_provider_failing_reports_the_last_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_pool, "gemini_keys", lambda: ["k1"])
    monkeypatch.setattr(api_pool, "groq_keys", lambda: ["g1"])

    def gemini_dead(prompt: str, key: str) -> str:
        raise RuntimeError("gemini down")

    def groq_dead(prompt: str, key: str) -> str:
        raise RuntimeError("groq down too")

    monkeypatch.setattr(api_pool, "_gemini_generate", gemini_dead)
    monkeypatch.setattr(api_pool, "_groq_generate", groq_dead)

    answer, error = api_pool.generate_text("hi")

    assert answer == ""
    assert "groq down too" in error
