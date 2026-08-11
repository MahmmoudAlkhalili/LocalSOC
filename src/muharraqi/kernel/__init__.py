"""The kernel: conversation orchestration.

Depends only on :mod:`muharraqi.core`. It never imports an adapter, so it can
be exercised end to end against fakes with no network, no audio hardware, and
no API key.
"""

from muharraqi.kernel.backoff import Backoff, BackoffPolicy
from muharraqi.kernel.dispatcher import ToolDispatcher
from muharraqi.kernel.engine import ConversationEngine
from muharraqi.kernel.playback import PlaybackBuffer

__all__ = [
    "Backoff",
    "BackoffPolicy",
    "ConversationEngine",
    "PlaybackBuffer",
    "ToolDispatcher",
]
