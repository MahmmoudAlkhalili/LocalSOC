"""The memory layer: facts, journal, dialect, episodes, and consolidation.

Every store is pointed at a scratch directory; the Groq distiller is replaced
by a fake, so nothing here touches the network or real state.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from muharraqi.adapters.presenter.journal import JournalPresenter
from muharraqi.kernel.prompt import PromptContext, assemble
from muharraqi.memory import consolidate, dialect, episodes, facts, journal

# ── facts ────────────────────────────────────────────────────────────────────


def test_a_saved_fact_survives_and_renders_for_the_prompt(tmp_path: Path) -> None:
    facts.save_fact("preferences", "coffee", "black, no sugar", root=tmp_path)
    facts.save_fact("identity", "language", "Gulf Arabic and English", root=tmp_path)

    digest = facts.prompt_digest(tmp_path)

    assert digest is not None
    assert "coffee: black, no sugar" in digest
    assert "WHAT YOU KNOW ABOUT THE USER" in digest


def test_arabic_facts_round_trip_intact(tmp_path: Path) -> None:
    facts.save_fact("dialect_notes", "greeting", "شلونك يا محرقي", root=tmp_path)
    stored = facts.load_facts(tmp_path)
    assert stored["dialect_notes"]["greeting"]["value"] == "شلونك يا محرقي"


def test_saving_overwrites_the_same_key_not_the_store(tmp_path: Path) -> None:
    facts.save_fact("preferences", "coffee", "with milk", root=tmp_path)
    facts.save_fact("preferences", "coffee", "black", root=tmp_path)
    facts.save_fact("preferences", "tea", "karak", root=tmp_path)

    stored = facts.load_facts(tmp_path)["preferences"]
    assert stored["coffee"]["value"] == "black"
    assert stored["tea"]["value"] == "karak"


def test_an_empty_facts_store_says_nothing(tmp_path: Path) -> None:
    assert facts.prompt_digest(tmp_path) is None


# ── journal ──────────────────────────────────────────────────────────────────


def test_the_journal_records_and_replays_the_conversation(tmp_path: Path) -> None:
    journal.append_line("user", "remind me about the oven", root=tmp_path)
    journal.append_line("muharraqi", "Reminder set, sir.", root=tmp_path)

    context = journal.recent_context(root=tmp_path)

    assert context is not None
    assert "remind me about the oven" in context
    assert "Reminder set, sir." in context
    assert "never greet as a stranger" in context


def test_the_tail_is_trimmed_from_the_front_keeping_the_freshest(tmp_path: Path) -> None:
    for index in range(200):
        journal.append_line("user", f"line number {index:03d} " + "x" * 80, root=tmp_path)

    context = journal.recent_context(max_chars=2000, root=tmp_path)

    assert context is not None
    assert "line number 199" in context, "the newest line must always survive"
    assert "line number 000" not in context, "the oldest must be the one trimmed"


def test_blank_lines_are_not_journalled(tmp_path: Path) -> None:
    journal.append_line("user", "   ", root=tmp_path)
    assert journal.recent_context(root=tmp_path) is None


def test_the_journal_presenter_records_only_the_conversation(tmp_path: Path) -> None:
    """Tool mechanics and chatter are deliberately NOT journalled: a tool that
    fails once and is then fixed must not poison memory into 'I can't' forever.
    The spoken words already carry whatever the user needs to remember."""
    presenter = JournalPresenter(tmp_path)
    presenter.user_said("set the volume to 30")
    presenter.assistant_said("Done, sir.")
    presenter.tool_finished("computer_settings", "Could not set volume: bug", failed=True)
    presenter.problem("some operational problem")
    presenter.notice("Reconnecting in 1.0s...")

    entries = journal.tail_entries(tmp_path)

    speakers = [entry["speaker"] for entry in entries]
    assert speakers == ["user", "muharraqi"], "only the conversation is memory"
    blob = " ".join(entry["text"] for entry in entries)
    assert "Could not set volume" not in blob, "a tool failure must never poison memory"
    assert "Reconnecting" not in blob


# ── dialect ──────────────────────────────────────────────────────────────────


def test_taught_words_accumulate_and_render(tmp_path: Path) -> None:
    dialect.append_entry("«يبّه» — exclamation of surprise", root=tmp_path)
    dialect.append_entry("«چذي» — like this", root=tmp_path)

    digest = dialect.prompt_digest(tmp_path)

    assert digest is not None
    assert "يبّه" in digest
    assert "چذي" in digest
    assert "MY BAHRAINI DIALECT" in digest


def test_the_dialect_digest_is_bounded_newest_first(tmp_path: Path) -> None:
    for index in range(200):
        dialect.append_entry(f"entry {index:03d} " + "و" * 40, root=tmp_path)

    digest = dialect.prompt_digest(tmp_path)

    assert digest is not None
    assert len(digest) < 3000
    assert "entry 199" in digest


# ── episodes ─────────────────────────────────────────────────────────────────


def test_episodes_render_with_open_loops_deduplicated(tmp_path: Path) -> None:
    episodes.append_episode(
        {"summary": "Debugged the voice button.", "learned": ["prefers brevity"],
         "open_loops": ["test from the phone"], "importance": 4},
        root=tmp_path,
    )
    episodes.append_episode(
        {"summary": "Built the memory layer.", "learned": [],
         "open_loops": ["test from the phone", "add web search"], "importance": 5},
        root=tmp_path,
    )

    digest = episodes.prompt_digest(tmp_path)

    assert digest is not None
    assert "Debugged the voice button." in digest
    assert "learned: prefers brevity" in digest
    assert "OPEN LOOPS" in digest
    assert digest.count("test from the phone") == 1, "loops must be de-duplicated"


# ── consolidation ────────────────────────────────────────────────────────────


def _fill_journal(tmp_path: Path) -> None:
    for index in range(10):
        journal.append_line("user", f"question {index} about the project", root=tmp_path)
        journal.append_line("muharraqi", f"answer {index}, sir", root=tmp_path)


def test_a_session_is_distilled_into_an_episode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill_journal(tmp_path)
    monkeypatch.setattr(consolidate, "_groq_keys", lambda: ["fake-key"])
    monkeypatch.setattr(
        consolidate,
        "_chat",
        lambda transcript, key, **_: json.dumps(
            {"summary": "Ahmed asked ten questions.", "learned": ["curious"],
             "open_loops": ["answer question 11"], "importance": 3}
        ),
    )

    result = consolidate.run(tmp_path)

    assert result.consolidated, result.reason
    saved = episodes.recent_episodes(10, root=tmp_path)
    assert len(saved) == 1
    assert saved[0]["summary"] == "Ahmed asked ten questions."

    # A second run has nothing new: the offset advanced.
    again = consolidate.run(tmp_path)
    assert not again.consolidated
    assert "nothing new" in again.reason


def test_no_groq_key_is_an_honest_skip_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill_journal(tmp_path)
    monkeypatch.setattr(consolidate, "_groq_keys", lambda: [])

    result = consolidate.run(tmp_path)

    assert not result.consolidated
    assert "no Groq key" in result.reason


def test_a_failed_distillation_keeps_the_journal_eligible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill_journal(tmp_path)
    monkeypatch.setattr(consolidate, "_groq_keys", lambda: ["dead-key"])

    def explode(transcript: str, key: str, **_: object) -> str:
        raise OSError("api unreachable")

    monkeypatch.setattr(consolidate, "_chat", explode)

    result = consolidate.run(tmp_path)
    assert not result.consolidated
    assert "failed on every key" in result.reason

    # The offset did NOT advance: a later run with a working key still sees it.
    monkeypatch.setattr(
        consolidate,
        "_chat",
        lambda transcript, key, **_: json.dumps({"summary": "Recovered.", "importance": 2}),
    )
    retry = consolidate.run(tmp_path)
    assert retry.consolidated


def test_a_tiny_session_is_not_worth_an_episode(tmp_path: Path) -> None:
    journal.append_line("user", "hi", root=tmp_path)
    result = consolidate.run(tmp_path)
    assert not result.consolidated


# ── memory in the prompt ─────────────────────────────────────────────────────


def test_memory_flows_into_the_assembled_prompt(tmp_path: Path) -> None:
    facts.save_fact("preferences", "coffee", "black", root=tmp_path)
    dialect.append_entry("«زين» — good", root=tmp_path)
    journal.append_line("user", "yesterday we fixed the microphone", root=tmp_path)
    episodes.append_episode(
        {"summary": "Fixed the microphone gate.", "open_loops": ["phone test"],
         "importance": 4},
        root=tmp_path,
    )

    assembled = assemble(PromptContext(data_root=tmp_path))

    for name in ("long_term_memory", "dialect", "episodes", "journal_tail"):
        assert name in assembled.injected_names, f"{name} did not inject"
    assert "coffee: black" in assembled.text
    assert "زين" in assembled.text
    assert "yesterday we fixed the microphone" in assembled.text
    assert "phone test" in assembled.text
    # Order holds: memory precedes the persona.
    assert assembled.text.index("WHAT YOU KNOW ABOUT THE USER") < assembled.text.index(
        "MUHARRAQI CORE PROTOCOL"
    )


def test_a_leaked_silent_plan_is_never_journalled_nor_read_back(tmp_path: Path) -> None:
    """Seen live: the audio model spoke its 'silent plan', the journal kept it,
    the injected tail taught the next session to do it again. Poison, twice over."""
    presenter = JournalPresenter(tmp_path)
    presenter.assistant_said("🧠 Silent Plan:\nThe user asked X. I will use the mic_check tool.")
    presenter.assistant_said("Silent plan: call the weather tool, then answer.")
    presenter.assistant_said("It is 34 degrees in Muharraq, sir.")

    entries = journal.tail_entries(tmp_path)
    assert [e["text"] for e in entries] == ["It is 34 degrees in Muharraq, sir."]

    # Even a line that slipped in by other means is filtered on the way out.
    journal.append_line("muharraqi", "🧠 Silent Plan: sneaky", root=tmp_path)
    assert all("Silent" not in e["text"] for e in journal.tail_entries(tmp_path))
    context = journal.recent_context(root=tmp_path)
    assert context is not None and "Silent" not in context
