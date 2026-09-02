"""A presenter that remembers instead of displaying.

Plugged into the same fan-out as the console and the browser, it appends the
conversation to the journal as it happens - which is the entire live half of
the memory layer. Every write is guarded: a full disk must cost a journal
line, never the audio path.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

from muharraqi.core.conversation import ConversationState
from muharraqi.memory import journal

__all__ = ["JournalPresenter"]


class JournalPresenter:
    """Satisfies :class:`Presenter`; records the conversation to disk."""

    def __init__(self, root: Path | None = None) -> None:
        self._root = root

    def state_changed(self, state: ConversationState) -> None:
        pass  # State flicker is display, not conversation.

    def user_said(self, text: str) -> None:
        with contextlib.suppress(Exception):
            journal.append_line("user", text, root=self._root)

    def assistant_said(self, text: str) -> None:
        # A leaked "silent plan" is not conversation; journalling it would
        # teach the next session to leak again (seen live). Drop it here.
        if journal.is_narration(text):
            return
        with contextlib.suppress(Exception):
            journal.append_line("muharraqi", text, root=self._root)

    def transcript_delta(self, speaker: str, text: str) -> None:
        # Memory records finished turns, never the word-by-word growth: one
        # entry per turn arrives through assistant_said / user_said. (Before
        # coalescing, every streamed word was journalled as its own line -
        # that is the pollution this replaces.)
        pass

    def tool_started(self, name: str) -> None:
        pass

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None:
        # Deliberately NOT journalled. Tool mechanics - especially failures -
        # poison memory: a bug that fails once and is then fixed would otherwise
        # live in the journal forever, teaching the assistant it "can't" do
        # something it now can. The assistant's own spoken words already carry
        # whatever outcome the user needs to remember. Failures belong in the
        # failure ledger (failure_report), not the conversation memory.
        pass

    def notice(self, message: str) -> None:
        pass  # Reconnect chatter would drown the conversation.

    def problem(self, message: str) -> None:
        pass  # Operational, not conversational; see tool_finished above.
