"""Every API key the system may use, discovered in exactly one place.

Before this module, four different tools each carried their own copy of
"primary key env vars, then the comma-separated spare pool, deduplicated".
Copies drift; this is now the single truth. Discovery only - no network,
no SDK - so anything in any layer may import it.

Sources, in order (environment overrides ``.env``):

* Gemini - each name in :data:`API_KEY_ENV_VARS`, then the comma-separated
  ``MUHARRAQI_GEMINI_API_KEYS`` spare pool;
* Groq - ``GROQ_API_KEY``, then the ``MUHARRAQI_GROQ_API_KEYS`` pool;
* OpenAI - ``OPENAI_API_KEY``, then the ``MUHARRAQI_OPENAI_API_KEYS`` pool
  (used only by the computer_use tool today).
"""

from __future__ import annotations

from collections.abc import Mapping

from muharraqi.config.dotenv import load_dotenv
from muharraqi.config.settings import API_KEY_ENV_VARS

__all__ = [
    "GEMINI_POOL_ENV_VAR",
    "GROQ_MODELS",
    "GROQ_POOL_ENV_VAR",
    "OPENAI_POOL_ENV_VAR",
    "gemini_keys",
    "groq_keys",
    "openai_keys",
]

GEMINI_POOL_ENV_VAR = "MUHARRAQI_GEMINI_API_KEYS"
GROQ_POOL_ENV_VAR = "MUHARRAQI_GROQ_API_KEYS"
OPENAI_POOL_ENV_VAR = "MUHARRAQI_OPENAI_API_KEYS"

#: Groq models to try, in order. Groq retires models without notice (the
#: 70B Llama vanished overnight with a 404), so every Groq caller walks this
#: list on "model not found" instead of dying with the first name.
GROQ_MODELS: tuple[str, ...] = (
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "qwen/qwen3.6-27b",
)


def _environment() -> Mapping[str, str]:
    """The merged environment. Injectable seam for tests."""
    import os

    return {**load_dotenv(), **os.environ}


def _collect(env: Mapping[str, str], singles: tuple[str, ...], pool_var: str) -> list[str]:
    keys: list[str] = []
    for name in singles:
        value = (env.get(name) or "").strip()
        if value:
            keys.append(value)
    for spare in (env.get(pool_var) or "").split(","):
        spare = spare.strip()
        if spare:
            keys.append(spare)
    return list(dict.fromkeys(keys))  # order preserved, duplicates dropped


def gemini_keys() -> list[str]:
    """Every usable Gemini key: the primary first, then the spare pool."""
    return _collect(_environment(), tuple(API_KEY_ENV_VARS), GEMINI_POOL_ENV_VAR)


def groq_keys() -> list[str]:
    """Every usable Groq key, primary first."""
    return _collect(_environment(), ("GROQ_API_KEY",), GROQ_POOL_ENV_VAR)


def openai_keys() -> list[str]:
    """Every usable OpenAI key, primary first."""
    return _collect(_environment(), ("OPENAI_API_KEY",), OPENAI_POOL_ENV_VAR)
