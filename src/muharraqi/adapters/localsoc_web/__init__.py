"""Flagship offline FastAPI Web Console for LocalSOC (graduation-project UI)."""

from __future__ import annotations

from muharraqi.adapters.localsoc_web.server import create_app, run_server

__all__ = ["create_app", "run_server"]
