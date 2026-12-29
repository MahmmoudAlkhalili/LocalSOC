"""Tool registration and discovery.

A decorator binds a :class:`~muharraqi.core.tools.ToolSpec` to a function; the
registry collects them and can hand the model a ready-to-send declaration list.

Two behaviours are deliberate:

* **Duplicate names raise.** A silently overridden tool is exactly the class of
  bug a registry exists to prevent, so it fails at import instead.
* **A broken slice is skipped, not fatal.** One malformed tool must never stop
  the assistant from starting; it is reported and the rest still load.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from muharraqi.core.tools import ToolResult, ToolSpec
from muharraqi.tools.context import ToolContext

__all__ = [
    "LOCALSOC_ALLOWED_TOOLS",
    "RegisteredTool",
    "ToolHandler",
    "ToolRegistry",
    "default_registry",
    "tool",
]

#: Isolated tool roster exposed when Muharraqi runs in offline LocalSOC mode.
#: Legacy cloud/desktop/phone/web tools remain disabled to minimize attack surface.
LOCALSOC_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "soc_live_windows_logs",
        "soc_linux_audit_logs",
        "soc_sigma_filter",
        "soc_injection_guard",
        "soc_mitre_search",
        "soc_triage_alert",
        "soc_replay_logs",
        "soc_evaluate",
        "system_status",
        "file_processor",
    }
)

_log = logging.getLogger(__name__)

# A tool body: given parsed arguments and ambient context, return something
# speakable. Returning a bare string is allowed and means "success".
ToolHandler = Callable[[Mapping[str, Any], ToolContext], "ToolResult | str"]


@dataclass(frozen=True, slots=True)
class RegisteredTool:
    """A spec bound to the callable that implements it."""

    spec: ToolSpec
    handler: ToolHandler

    @property
    def name(self) -> str:
        return self.spec.name

    def run(self, arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
        """Invoke the body and normalise whatever it returned.

        Exceptions are *not* caught here. The dispatcher owns failure policy
        (timeouts, honest error text) so that policy lives in exactly one place.
        """
        outcome = self.handler(arguments, context)
        if isinstance(outcome, ToolResult):
            return outcome
        return ToolResult.ok(str(outcome))


class ToolRegistry:
    """The catalogue of everything the assistant can do."""

    def __init__(self) -> None:
        self._tools: dict[str, RegisteredTool] = {}

    def register(self, registered: RegisteredTool) -> RegisteredTool:
        existing = self._tools.get(registered.name)
        if existing is not None:
            raise ValueError(
                f"tool {registered.name!r} is already registered by "
                f"{existing.handler.__module__}; refusing to let "
                f"{registered.handler.__module__} silently replace it"
            )
        self._tools[registered.name] = registered
        return registered

    def get(self, name: str) -> RegisteredTool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self) -> list[ToolSpec]:
        return [self._tools[name].spec for name in self.names()]

    def declarations(self) -> list[dict[str, Any]]:
        """Wire-ready declarations, in a deterministic order."""
        return [spec.declaration() for spec in self.specs()]

    def __len__(self) -> int:
        return len(self._tools)

    def __iter__(self) -> Iterator[RegisteredTool]:
        return iter(self._tools[name] for name in self.names())

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def filtered(self, allowed: Collection[str]) -> ToolRegistry:
        """Return a new registry containing only tools whose names are in ``allowed``."""
        subset = ToolRegistry()
        allowed_set = set(allowed)
        for registered in self:
            if registered.name in allowed_set:
                subset.register(registered)
        return subset

    def discover(
        self,
        package: str = "muharraqi.tools",
        *,
        allowed: Collection[str] | None = None,
    ) -> list[str]:
        """Load the built-in tool slices into this registry.

        Importing a slice runs its ``@tool`` decorator, which registers it in
        :data:`default_registry` - the catalogue of everything shipped in the
        source tree. Those tools are then adopted into ``self``, so a caller
        holding a fresh registry gets the same roster. Going through the shared
        catalogue keeps this correct on a second call, when Python's import
        cache means the decorators do not run again.

        When ``allowed`` is supplied (e.g. :data:`LOCALSOC_ALLOWED_TOOLS`), only
        those slices are imported and adopted into ``self``, leaving legacy tools
        isolated.

        Returns the names of slices that failed to load, having logged each -
        an honest shortfall rather than a silently smaller toolset.
        """
        failures: list[str] = []
        allowed_set = set(allowed) if allowed is not None else None
        root = importlib.import_module(package)
        for module_info in pkgutil.iter_modules(root.__path__):
            if not module_info.ispkg:
                continue
            if allowed_set is not None and module_info.name not in allowed_set:
                continue
            slice_module = f"{package}.{module_info.name}.tool"
            try:
                importlib.import_module(slice_module)
            except Exception as exc:  # noqa: BLE001 - one bad slice must not be fatal
                failures.append(module_info.name)
                _log.error("tool slice %r failed to load: %s", module_info.name, exc)

        if self is not default_registry:
            for registered in default_registry:
                if allowed_set is not None and registered.name not in allowed_set:
                    continue
                if registered.name not in self._tools:
                    self._tools[registered.name] = registered
        return failures


#: The registry the application uses. Slices register into it at import time.
default_registry = ToolRegistry()


def tool(
    *,
    name: str,
    description: str,
    parameters: Mapping[str, Any] | None = None,
    timeout_seconds: float = 30.0,
    registry: ToolRegistry | None = None,
) -> Callable[[ToolHandler], ToolHandler]:
    """Declare a function as a tool.

    The decorated function is returned unchanged, so it stays directly callable
    in unit tests without going through the registry at all.
    """
    target = default_registry if registry is None else registry

    def decorate(handler: ToolHandler) -> ToolHandler:
        spec = ToolSpec(
            name=name,
            description=description,
            parameters=parameters,
            timeout_seconds=timeout_seconds,
        )
        target.register(RegisteredTool(spec=spec, handler=handler))
        return handler

    return decorate


def build_declarations(specs: Sequence[ToolSpec]) -> list[dict[str, Any]]:
    """Declarations for an arbitrary set of specs (used by adapters)."""
    return [spec.declaration() for spec in specs]
