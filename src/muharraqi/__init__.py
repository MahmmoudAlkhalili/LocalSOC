"""Muharraqi - a real-time, voice-first personal AI assistant.

Package layout (imports always point inward):

    core/       Domain types and ports. Depends on nothing but the stdlib.
    kernel/     Orchestration: the conversation engine, playback, dispatch.
                Depends only on ``core``.
    tools/      Vertical slices. One folder per tool: schema + body together.
    adapters/   Implementations of the ports (speech API, audio devices, UI).
    config/     Typed settings and filesystem locations.
    app/        Composition root. The only place that wires the halves together.
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
