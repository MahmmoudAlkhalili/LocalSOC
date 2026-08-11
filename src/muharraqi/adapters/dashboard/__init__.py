"""Browser dashboard: a second face for the same conversation.

The server holds no intelligence. Typed commands go into the engine through the
same port a console would use, and conversation events come back out to every
connected browser. Swapping or deleting this adapter changes nothing about how
the assistant thinks.
"""

from muharraqi.adapters.dashboard.hub import DashboardHub
from muharraqi.adapters.dashboard.server import DashboardServer, web_backend_available

__all__ = ["DashboardHub", "DashboardServer", "web_backend_available"]
