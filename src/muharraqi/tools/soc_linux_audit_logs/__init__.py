"""LocalSOC tool slice: Linux server audit log scanner (auditd / auth.log / syslog / journald)."""

from __future__ import annotations

from .tool import soc_linux_audit_logs

__all__ = ["soc_linux_audit_logs"]
