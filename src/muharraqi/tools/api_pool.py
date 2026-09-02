"""One place to ask a text model - every key, every provider, in order.

``generate_text`` walks the whole roster before giving up: each Gemini key in
turn (a 429 on one falls through to the next), then each Groq key with an
open-weights model over plain HTTP. A quota-limited day degrades to a
different provider instead of a "try again later" excuse - and when truly
nothing is configured or reachable, the error says exactly that, because a
fabricated answer is the one thing this system never returns.

Text only, deliberately: vision calls need Gemini-specific request shapes and
stay in their tools (sourcing keys from :mod:`muharraqi.config.keys`), and the
memory consolidator keeps its JSON-mode Groq call for the same reason. This
module is for "here is a prompt, get me an answer from anything alive".
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from muharraqi.config.keys import GROQ_MODELS, gemini_keys, groq_keys

__all__ = ["NO_KEY_ERROR", "generate_text", "has_any_key"]

_GEMINI_MODEL = "gemini-2.5-flash"
_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"

NO_KEY_ERROR = (
    "No Gemini or Groq key is configured, so I cannot reach a text model. "
    "Set GEMINI_API_KEY or MUHARRAQI_GROQ_API_KEYS."
)


def has_any_key() -> bool:
    """Whether any text provider is configured at all."""
    return bool(gemini_keys() or groq_keys())


def _record_use(provider: str) -> None:
    """Note which provider answered, for the dashboard's brain indicator.

    Best-effort telemetry: a full disk must never fail a generation that
    already succeeded.
    """
    from datetime import datetime

    from muharraqi.config.paths import resolve_paths

    try:
        path = resolve_paths().state_dir / "api_status.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "provider": provider,
                    "ts": datetime.now().isoformat(timespec="seconds"),
                }
            ),
            encoding="utf-8",
        )
    except OSError:
        pass


def _gemini_generate(prompt: str, api_key: str) -> str:
    """One Gemini call. Injectable seam for tests."""
    from google import genai

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(model=_GEMINI_MODEL, contents=prompt)
    return (getattr(response, "text", "") or "").strip()


def _groq_generate(prompt: str, api_key: str) -> str:
    """One Groq call over plain HTTP - no SDK needed. Injectable seam for tests.

    Walks :data:`GROQ_MODELS` on a 404: Groq retires models without notice,
    and a retired name must cost one extra request, not the whole fallback.
    """
    last: Exception | None = None
    for model in GROQ_MODELS:
        payload = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            _GROQ_URL,
            data=payload,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                # Cloudflare fronts this API and rejects UA-less requests with
                # a 403 (error 1010); any honest identifier passes.
                "User-Agent": "muharraqi/0.1",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:  # model retired - try the next name
                last = exc
                continue
            raise
        content = body["choices"][0]["message"]["content"]
        if not isinstance(content, str):
            raise ValueError("unexpected response shape")
        return content.strip()
    raise RuntimeError(f"no Groq model in {GROQ_MODELS} exists any more") from last


def generate_text(prompt: str) -> tuple[str, str]:
    """(answer, error) - exactly one is non-empty.

    Tries every Gemini key, then every Groq key. A missing google-genai
    install skips straight to Groq rather than failing: Groq needs nothing
    but the standard library.
    """
    gemini_pool = gemini_keys()
    groq_pool = groq_keys()
    if not gemini_pool and not groq_pool:
        return "", NO_KEY_ERROR

    last_error = "no provider attempted"
    for key in gemini_pool:
        try:
            answer = _gemini_generate(prompt, key)
        except ImportError:
            last_error = "google-genai is not installed (pip install -e .[live])"
            break  # every Gemini key needs the same missing SDK
        except Exception as exc:  # noqa: BLE001 - the next key is the retry
            last_error = str(exc)
            continue
        if answer:
            _record_use("gemini")
            return answer, ""
        last_error = "Gemini returned nothing"

    for key in groq_pool:
        try:
            answer = _groq_generate(prompt, key)
        except Exception as exc:  # noqa: BLE001 - the next key is the retry
            last_error = str(exc)
            continue
        if answer:
            _record_use("groq")
            return answer, ""
        last_error = "Groq returned nothing"

    return "", f"every text provider failed - last error: {last_error}"
