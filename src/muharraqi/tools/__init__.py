"""Tools: one vertical slice per capability.

Each slice is a package containing its schema and its implementation together.
Adding a capability means adding a folder; removing one means deleting it.
Nothing else in the codebase has to be edited either way.
"""

from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import RegisteredTool, ToolRegistry, tool

__all__ = ["RegisteredTool", "ToolContext", "ToolRegistry", "tool"]
