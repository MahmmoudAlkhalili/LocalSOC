"""Shared LocalSOC runtime hook (dependency-inversion holder).

Allows ``app/localsoc.py`` (composition root) to bind a configured
:class:`LocalSOCPipeline` backed by Ollama without ``tools/`` ever importing
``adapters/`` or ``app/``.
"""

from __future__ import annotations

from muharraqi.soc.models import AblationConfig
from muharraqi.soc.pipeline import LocalSOCPipeline

__all__ = [
    "configure_runtime_pipeline",
    "get_runtime_config",
    "get_runtime_pipeline",
]

_ACTIVE_PIPELINE: LocalSOCPipeline | None = None
_ACTIVE_CONFIG: AblationConfig = AblationConfig(name="5_localsoc_hardened")


def configure_runtime_pipeline(
    pipeline: LocalSOCPipeline | None,
    config: AblationConfig | None = None,
) -> None:
    """Bind the active LocalSOC pipeline & ablation config from the composition root."""
    global _ACTIVE_PIPELINE, _ACTIVE_CONFIG
    _ACTIVE_PIPELINE = pipeline
    if config is not None:
        _ACTIVE_CONFIG = config


def get_runtime_pipeline() -> LocalSOCPipeline:
    """Return the bound pipeline, or a default stdlib-only pipeline if unbound."""
    if _ACTIVE_PIPELINE is not None:
        return _ACTIVE_PIPELINE
    return LocalSOCPipeline()


def get_runtime_config() -> AblationConfig:
    """Return the active runtime ablation configuration."""
    return _ACTIVE_CONFIG
