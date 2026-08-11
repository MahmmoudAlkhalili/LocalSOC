"""The tool contract.

A tool is the only way the assistant affects the world: the model asks for one
by name, the system runs it, and the result goes back into the conversation.

One tool is exactly four things - a name, a description, a parameter schema,
and a callable that returns something speakable. Keeping those four together
(rather than a schema in one file and a body in another, joined by a dispatch
chain in a third) is what makes adding a capability a single-folder change.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = ["ToolCall", "ToolInvocation", "ToolResult", "ToolSpec"]


def _is_empty_object_schema(parameters: Mapping[str, Any] | None) -> bool:
    """True when a schema declares an object with no properties.

    Realtime speech APIs reject such a declaration and tear down the whole
    socket rather than skipping the offending tool, which presents as the
    entire assistant dying the moment one no-argument tool is registered. The
    correct wire form is to omit ``parameters`` entirely, so this predicate
    exists to be enforced at a single chokepoint (:meth:`ToolSpec.declaration`)
    instead of being rediscovered per tool.
    """
    if parameters is None:
        return True
    declared_type = str(parameters.get("type", "")).upper()
    return declared_type == "OBJECT" and not parameters.get("properties")


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """What the model is told about one capability."""

    name: str
    description: str
    parameters: Mapping[str, Any] | None = None
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not self.name or not self.name.isidentifier():
            raise ValueError(f"tool name must be a valid identifier, got {self.name!r}")
        if not self.description.strip():
            raise ValueError(f"tool {self.name!r} must carry a description")
        if self.timeout_seconds <= 0:
            raise ValueError(f"tool {self.name!r} needs a positive timeout")

    def declaration(self) -> dict[str, Any]:
        """The provider-neutral function declaration, safe to send as-is."""
        declared: dict[str, Any] = {"name": self.name, "description": self.description}
        if not _is_empty_object_schema(self.parameters):
            assert self.parameters is not None  # narrowed by the predicate
            declared["parameters"] = dict(self.parameters)
        return declared


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A request from the model to run one tool."""

    id: str
    name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolResult:
    """The outcome of running one tool.

    ``failed`` is carried explicitly rather than sniffed out of ``text`` later.
    A tool that could not do its job must say so, and the rest of the system
    must be able to tell without pattern-matching prose.
    """

    text: str
    silent: bool = False
    failed: bool = False

    @classmethod
    def ok(cls, text: str, *, silent: bool = False) -> ToolResult:
        return cls(text=text, silent=silent)

    @classmethod
    def failure(cls, text: str) -> ToolResult:
        return cls(text=text, failed=True)


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    """A call paired with what actually happened, ready to send back."""

    call: ToolCall
    result: ToolResult
