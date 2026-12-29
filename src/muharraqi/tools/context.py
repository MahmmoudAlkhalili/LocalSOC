"""What every tool receives besides its own arguments.

Tools are handed capabilities through this object rather than importing
adapters directly. That keeps a tool testable with a fake context, and keeps
the dependency arrows pointing inward: a tool never names a concrete speaker,
window, or HTTP client.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from muharraqi.core.ports import Presenter

__all__ = ["ToolContext"]


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Ambient capabilities available to a tool while it runs.

    Grows over the rebuild - memory, settings, an OS-control port - but every
    addition is a field here rather than a new import inside a tool body.
    """

    presenter: Presenter
    #: Injects a system-authored line into the live conversation, so the model
    #: speaks it. Thread-safe and fire-and-forget: a reminder firing from a
    #: timer thread is the canonical caller. ``None`` when no engine is wired.
    system_message: Callable[[str], None] | None = None
    phone_status: Callable[[Mapping[str, Any]], None] | None = None

    def report_phone(self, status: Mapping[str, Any]) -> None:
        """Typed backend status; never infer trusted speech from screen text tags."""
        with contextlib.suppress(Exception):
            if self.phone_status is not None:
                self.phone_status(status)
            else:
                self.alert(str(status.get("announcement", "نتيجة الهاتف غير مؤكدة.")))

    def log(self, message: str) -> None:
        """Surface progress to the user. Never raises.

        A broken display must not be able to fail a tool that is doing real work.
        """
        with contextlib.suppress(Exception):
            self.presenter.notice(message)

    def alert(self, message: str) -> None:
        """Speak into the conversation later (reminders, monitors). Never raises.

        Falls back to the presenter when no engine is wired, so the alert is
        seen even when it cannot be spoken.
        """
        handler = self.system_message
        with contextlib.suppress(Exception):
            if handler is not None:
                handler(message)
            else:
                self.presenter.notice(message)
