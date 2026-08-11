"""Memory: what محرقي keeps between runs.

Four stores, all plain files under ``data/state/`` so a human can open any of
them in a text editor and see exactly what the assistant "knows" - memory you
can audit, per the project's honesty doctrine:

    facts.py        memory.json      durable facts about the user, saved by tool
    journal.py      journal.jsonl    every conversation line, appended live
    dialect.py      dialect.md       the Bahraini words and jokes Ahmed teaches
    episodes.py     episodes.jsonl   distilled sessions: summary + open loops

``consolidate.py`` turns raw journal into episodes at session end, using the
spare Groq keys so the voice loop's own quota is never spent on reflection.

This package may import ``core`` and ``config`` only. Kernel prompt steps and
tool slices read it; it never reaches outward - enforced by
``tests/test_architecture.py``.
"""
