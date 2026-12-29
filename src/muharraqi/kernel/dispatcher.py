"""Running tools on behalf of the model.

Tool bodies are ordinary blocking functions - they open files, shell out, call
HTTP APIs. They therefore run on a worker thread so a slow tool cannot stall
the audio loop, and under a timeout so a hung tool cannot strand a voice turn.

Failure policy lives here, in one place: an unknown tool, a raised exception,
and a timeout all become a *spoken, honest* result rather than an exception
that kills the session or a cheerful string that pretends the work happened.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from muharraqi.core.ports import Presenter
from muharraqi.core.tools import ToolCall, ToolInvocation, ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry

__all__ = ["ToolDispatcher"]

_log = logging.getLogger(__name__)


class ToolDispatcher:
    """Turns :class:`ToolCall` requests into :class:`ToolInvocation` outcomes."""

    def __init__(
        self,
        registry: ToolRegistry,
        presenter: Presenter,
        *,
        max_workers: int = 8,
        system_message: Callable[[str], None] | None = None,
        phone_status: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> None:
        self._registry = registry
        self._presenter = presenter
        self._context = ToolContext(
            presenter=presenter, system_message=system_message, phone_status=phone_status,
        )
        # A dedicated pool rather than asyncio's shared default executor. A tool
        # that overruns its timeout keeps running on its thread - it cannot be
        # force-killed - and the event loop joins its *default* executor before
        # closing. Isolating tools means one stuck tool delays neither the loop's
        # own work nor its shutdown.
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="muharraqi-tool",
        )

    def shutdown(self, *, wait: bool = False) -> None:
        """Release the worker pool. ``wait=False`` never blocks on a stuck tool."""
        self._executor.shutdown(wait=wait, cancel_futures=True)

    async def dispatch_all(self, calls: Sequence[ToolCall]) -> list[ToolInvocation]:
        """Run every requested tool concurrently and collect the outcomes."""
        if not calls:
            return []
        results = await asyncio.gather(*(self.dispatch(call) for call in calls))
        return list(results)

    async def dispatch(self, call: ToolCall) -> ToolInvocation:
        """Run one tool, converting any failure into an honest result."""
        registered = self._registry.get(call.name)
        if registered is None:
            known = ", ".join(self._registry.names()) or "none"
            _log.warning("model requested unknown tool %r", call.name)
            return ToolInvocation(
                call=call,
                result=ToolResult.failure(
                    f"There is no tool called {call.name!r}. Available tools: {known}."
                ),
            )

        self._presenter.tool_started(call.name)
        timeout = registered.spec.timeout_seconds
        loop = asyncio.get_running_loop()
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(
                    self._executor, registered.run, call.arguments, self._context
                ),
                timeout=timeout,
            )
        except TimeoutError:
            # The worker thread cannot be force-killed; it will finish on its
            # own. We stop *waiting* so the voice turn continues, and we say so.
            _log.warning("tool %r exceeded its %.1fs budget", call.name, timeout)
            result = ToolResult.failure(
                f"The {call.name} tool did not finish within {timeout:.0f} seconds, "
                "so I stopped waiting for it."
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - any tool failure is reportable
            _log.exception("tool %r raised", call.name)
            result = ToolResult.failure(f"The {call.name} tool failed: {exc}")

        self._presenter.tool_finished(
            call.name,
            result.text[:120],
            failed=result.failed,
        )
        return ToolInvocation(call=call, result=result)
