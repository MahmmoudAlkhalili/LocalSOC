"""Hold phone speech until it agrees with a backend-authored status.

Buffer at the turn boundary because audio may arrive BEFORE a tool call. Ordinary
turns are released unchanged; phone results use an exact, bounded announcement.
No keyword guessing can accidentally approve 'pressed Share' after a failed tap.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from muharraqi.core.phone import phone_announcement
from muharraqi.core.tools import ToolInvocation


def _words(text: str) -> str:
    # Speech transcripts omit punctuation/diacritics and sometimes split words.
    text = re.sub(r"[\u064b-\u065f\u0670\u0640]", "", text).lower()
    text = text.translate(str.maketrans("أإآى", "اااي"))
    return "".join(c for c in text if c.isalnum())


class PhoneReplyGate:
    def __init__(self) -> None:
        self.active = False
        self.expected = ""
        self.pending = 0
        self.retry = False
        self.clear()

    def clear(self) -> None:
        self.audio: list[bytes] = []
        self.text = ""
        self.bytes = 0
        self.overflow = False

    def new_user(self) -> None:
        self.clear()
        # Never carry a completed task's success into a new user command.
        self.active = self.pending > 0
        self.expected = ""
        self.retry = False

    def feed_audio(self, pcm: bytes) -> None:
        self.bytes += len(pcm)
        if self.bytes > 3_000_000:  # About a minute of speech; bounded RAM.
            self.overflow = True
            self.audio.clear()
        elif not self.overflow:
            self.audio.append(pcm)

    def feed_text(self, text: str) -> None:
        self.text = (self.text + " " + text).strip()
        if len(self.text) > 12000:
            self.overflow = True
            self.text = self.text[:12000]

    def begin(self) -> None:
        self.clear()  # Discard any premature 'done' spoken before the tool call.
        self.active = True
        self.expected = ""
        self.retry = False
        self.pending += 1

    def status(self, state: Mapping[str, Any]) -> str:
        self.clear()
        self.active = True
        self.retry = False
        self.expected = phone_announcement(state)
        return self.expected

    def results(self, results: list[ToolInvocation]) -> str:
        self.pending = max(0, self.pending - 1)
        self.status({"state": "failed"})
        for result in results:
            if result.call.name != "android_task" or result.result.failed:
                continue
            try:
                state = json.loads(result.result.text)
            except (ValueError, TypeError):
                continue
            if isinstance(state, dict):
                self.status(state)
        return self.expected

    def allowed(self) -> bool:
        if self.overflow or self.pending:
            return False
        return not self.active or bool(self.expected and _words(self.text) == _words(self.expected))
