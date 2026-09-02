"""Console presenters.

Output is deliberately plain ASCII. Emoji in a Windows console raise
``UnicodeEncodeError`` under the default code page, which turns a cosmetic log
line into a crash inside the audio path - a failure mode worth designing out
rather than catching.
"""

from __future__ import annotations

import contextlib
import sys
from dataclasses import dataclass, field
from typing import TextIO

from muharraqi.core.conversation import ConversationState

__all__ = ["ConsolePresenter", "RecordingPresenter"]


class ConsolePresenter:
    """Prints the conversation to a stream. Satisfies :class:`Presenter`."""

    def __init__(self, stream: TextIO | None = None, *, assistant_name: str = "Muharraqi") -> None:
        self._stream = stream or sys.stdout
        self._assistant_name = assistant_name

    def _write(self, prefix: str, message: str) -> None:
        # A closed pipe or an encoding error must never propagate into the
        # audio path; a missing log line is the lesser failure by far.
        with contextlib.suppress(Exception):
            print(f"{prefix} {message}", file=self._stream, flush=True)

    def state_changed(self, state: ConversationState) -> None:
        self._write("[state]", state.value)

    def user_said(self, text: str) -> None:
        self._write("[you]", text)

    def assistant_said(self, text: str) -> None:
        self._write(f"[{self._assistant_name.lower()}]", text)

    def transcript_delta(self, speaker: str, text: str) -> None:
        # The console shows one finished line per turn (via user_said /
        # assistant_said), not a redraw per word: a terminal cannot rewrite a
        # printed line cleanly, and word-per-line is the very noise we removed.
        pass

    def tool_started(self, name: str) -> None:
        self._write("[tool]", f"{name} running...")

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None:
        status = "FAILED" if failed else "ok"
        self._write("[tool]", f"{name} {status}: {summary}")

    def notice(self, message: str) -> None:
        self._write("[sys]", message)

    def problem(self, message: str) -> None:
        self._write("[!!]", message)


@dataclass
class RecordingPresenter:
    """Captures everything instead of printing it, for assertions in tests."""

    states: list[ConversationState] = field(default_factory=list)
    user_lines: list[str] = field(default_factory=list)
    assistant_lines: list[str] = field(default_factory=list)
    #: The last accumulated text seen per speaker, so a test can assert the
    #: live turn grew rather than arriving in one lump.
    partials: list[tuple[str, str]] = field(default_factory=list)
    tools_started: list[str] = field(default_factory=list)
    tools_finished: list[tuple[str, str, bool]] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def state_changed(self, state: ConversationState) -> None:
        self.states.append(state)

    def user_said(self, text: str) -> None:
        self.user_lines.append(text)

    def assistant_said(self, text: str) -> None:
        self.assistant_lines.append(text)

    def transcript_delta(self, speaker: str, text: str) -> None:
        self.partials.append((speaker, text))

    def tool_started(self, name: str) -> None:
        self.tools_started.append(name)

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None:
        self.tools_finished.append((name, summary, failed))

    def notice(self, message: str) -> None:
        self.notices.append(message)

    def problem(self, message: str) -> None:
        self.problems.append(message)
