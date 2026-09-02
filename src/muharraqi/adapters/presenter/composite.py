"""Show the same conversation in several places at once.

The engine holds exactly one presenter. Running the console and the browser
together is therefore a composition concern, not an engine concern - which is
why this is a presenter that owns presenters rather than a special case inside
the kernel.

One display failing never stops the others, and never reaches the audio path.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from typing import Any

from muharraqi.core.conversation import ConversationState
from muharraqi.core.ports import Presenter

__all__ = ["FanOutPresenter"]

_log = logging.getLogger(__name__)


class FanOutPresenter:
    """Broadcasts every event to each wrapped presenter in turn."""

    def __init__(self, presenters: Sequence[Presenter]) -> None:
        self._presenters = list(presenters)

    def _each(self, call: Callable[[Presenter], Any], label: str) -> None:
        for presenter in self._presenters:
            try:
                call(presenter)
            except Exception:  # noqa: BLE001 - one broken display must not stop the rest
                _log.debug("presenter %r failed on %s", presenter, label, exc_info=True)

    def state_changed(self, state: ConversationState) -> None:
        self._each(lambda p: p.state_changed(state), "state_changed")

    def user_said(self, text: str) -> None:
        self._each(lambda p: p.user_said(text), "user_said")

    def assistant_said(self, text: str) -> None:
        self._each(lambda p: p.assistant_said(text), "assistant_said")

    def transcript_delta(self, speaker: str, text: str) -> None:
        self._each(lambda p: p.transcript_delta(speaker, text), "transcript_delta")

    def tool_started(self, name: str) -> None:
        self._each(lambda p: p.tool_started(name), "tool_started")

    def tool_finished(self, name: str, summary: str, *, failed: bool) -> None:
        self._each(lambda p: p.tool_finished(name, summary, failed=failed), "tool_finished")

    def notice(self, message: str) -> None:
        self._each(lambda p: p.notice(message), "notice")

    def problem(self, message: str) -> None:
        self._each(lambda p: p.problem(message), "problem")
