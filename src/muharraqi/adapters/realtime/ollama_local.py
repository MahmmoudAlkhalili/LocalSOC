"""Offline Ollama local LLM adapter for Muharraqi / LocalSOC.

Zero cloud calls, zero API keys, zero third-party HTTP dependencies (uses Python
stdlib ``urllib.request`` talking strictly to localhost ``127.0.0.1:11434``).

Provides:
  1. :class:`OllamaTriageBackend` implementing :class:`muharraqi.soc.models.LocalLLMBackend`
     for deterministic JSON alert triage on 1B-3B (and 7B comparison) models.
  2. :class:`OllamaToolChat` for interactive multi-turn SOC assistant chat with
     native Ollama tool calling (plus safe JSON-in-text fallback for small SLMs).
  3. :class:`OllamaRealtimeClient` implementing :class:`muharraqi.core.ports.RealtimeClient`
     so Muharraqi's :class:`ConversationEngine` can run completely offline without Gemini.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import urllib.error
import urllib.request
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from muharraqi.core.conversation import (
    AssistantTranscript,
    SessionEvent,
    ToolCallsRequested,
    TurnComplete,
    UserTranscript,
)
from muharraqi.core.ports import RealtimeSession, SessionConfig
from muharraqi.core.tools import ToolCall, ToolInvocation, ToolSpec

__all__ = [
    "DEFAULT_OLLAMA_URL",
    "OllamaChatResponse",
    "OllamaRealtimeClient",
    "OllamaServerStatus",
    "OllamaToolCallTrace",
    "OllamaToolChat",
    "OllamaTriageBackend",
    "ollama_server_status",
    "specs_to_ollama_tools",
]

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
_log = logging.getLogger(__name__)

_TOOL_JSON_RE = re.compile(r"\{[\s\S]*?\}")


@dataclass(frozen=True, slots=True)
class OllamaServerStatus:
    """Honest local Ollama runtime readiness report."""

    base_url: str
    reachable: bool
    installed_models: tuple[str, ...] = ()
    error: str = ""

    def has_model(self, model: str) -> bool:
        target = model.strip().lower()
        if not target:
            return False
        for name in self.installed_models:
            low = name.lower()
            if low == target or low.split(":")[0] == target or low == f"{target}:latest":
                return True
        return False


@dataclass(frozen=True, slots=True)
class OllamaToolCallTrace:
    """One recorded tool execution inside a LocalSOC chat turn."""

    tool_name: str
    arguments: dict[str, Any]
    result_text: str
    failed: bool = False


@dataclass(frozen=True, slots=True)
class OllamaChatResponse:
    """Structured outcome of one interactive assistant turn."""

    reply: str
    model: str
    backend: str  # "ollama" | "offline_fallback"
    tool_traces: tuple[OllamaToolCallTrace, ...] = ()
    latency_ms: float = 0.0


def _http_json(
    url: str,
    payload: Mapping[str, Any] | None = None,
    *,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    """Perform a localhost-only JSON GET or POST using Python's stdlib."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(body) if body.strip() else {}
    return parsed if isinstance(parsed, dict) else {"data": parsed}


def ollama_server_status(
    base_url: str = DEFAULT_OLLAMA_URL,
    *,
    timeout_seconds: float = 2.0,
) -> OllamaServerStatus:
    """Probe localhost Ollama ``/api/tags`` without raising."""
    root = base_url.rstrip("/")
    try:
        data = _http_json(f"{root}/api/tags", None, timeout_seconds=timeout_seconds)
        models_raw = data.get("models", [])
        names: list[str] = []
        if isinstance(models_raw, list):
            for item in models_raw:
                if isinstance(item, Mapping) and item.get("name"):
                    names.append(str(item["name"]))
        return OllamaServerStatus(
            base_url=root,
            reachable=True,
            installed_models=tuple(sorted(names)),
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return OllamaServerStatus(
            base_url=root,
            reachable=False,
            installed_models=(),
            error=str(exc),
        )


def _lowercase_schema_types(obj: Any) -> Any:
    """Convert Gemini-style UPPERCASE JSON Schema types (OBJECT, STRING) to lowercase."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "type" and isinstance(v, str):
                out[k] = v.lower()
            else:
                out[k] = _lowercase_schema_types(v)
        return out
    if isinstance(obj, list):
        return [_lowercase_schema_types(x) for x in obj]
    return obj


def specs_to_ollama_tools(specs: Sequence[ToolSpec]) -> list[dict[str, Any]]:
    """Convert Muharraqi :class:`ToolSpec` items into Ollama ``/api/chat`` tool schema."""
    tools_payload: list[dict[str, Any]] = []
    for spec in specs:
        params = (
            _lowercase_schema_types(dict(spec.parameters))
            if spec.parameters
            else {"type": "object", "properties": {}}
        )
        tools_payload.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": params,
                },
            }
        )
    return tools_payload


def _extract_tool_calls(
    message: Mapping[str, Any],
    allowed_names: set[str],
) -> list[ToolCall]:
    """Read native Ollama ``tool_calls`` or fallback JSON tool invocations from small SLMs."""
    calls: list[ToolCall] = []
    raw_calls = message.get("tool_calls")
    if isinstance(raw_calls, list):
        for item in raw_calls:
            if not isinstance(item, Mapping):
                continue
            fn = item.get("function", {})
            if not isinstance(fn, Mapping):
                continue
            name = str(fn.get("name") or "").strip()
            if not name or (allowed_names and name not in allowed_names):
                continue
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if not isinstance(args, Mapping):
                args = {}
            calls.append(
                ToolCall(
                    id=str(item.get("id") or f"call-{uuid.uuid4().hex[:8]}"),
                    name=name,
                    arguments=dict(args),
                )
            )
    if calls:
        return calls

    # Fallback: some 1B-3B quantized models emit {"tool": "...", "arguments": {...}} in content.
    content = str(message.get("content") or "").strip()
    if not content or "{" not in content:
        return []
    for match in _TOOL_JSON_RE.finditer(content):
        try:
            obj = json.loads(match.group(0))
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, Mapping):
            continue
        name = str(obj.get("tool") or obj.get("name") or "").strip()
        if name and name in allowed_names:
            raw_args = obj.get("arguments", obj.get("params", {}))
            args_dict = dict(raw_args) if isinstance(raw_args, Mapping) else {}
            calls.append(
                ToolCall(
                    id=f"call-{uuid.uuid4().hex[:8]}",
                    name=name,
                    arguments=args_dict,
                )
            )
            break
    return calls


class OllamaTriageBackend:
    """Stage 5 local SLM backend talking to localhost Ollama ``/api/chat``."""

    def __init__(
        self,
        *,
        model: str = "qwen2.5:3b",
        base_url: str = DEFAULT_OLLAMA_URL,
        cpu_only: bool = True,
        timeout_seconds: float = 120.0,
        num_ctx: int = 1536,
        num_predict: int = 180,
        num_batch: int = 512,
        num_thread: int | None = None,
        availability_ttl_seconds: float = 5.0,
    ) -> None:
        import os

        self._model = model
        self.base_url = base_url.rstrip("/")
        self.cpu_only = cpu_only
        self.timeout_seconds = timeout_seconds
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.num_batch = num_batch
        env_threads = os.environ.get("LOCALSOC_NUM_THREAD", "").strip()
        self.num_thread = (
            num_thread
            if num_thread is not None
            else (int(env_threads) if env_threads.isdigit() and int(env_threads) > 0 else None)
        )
        self._availability_ttl = availability_ttl_seconds
        self._cached_available: tuple[float, bool] | None = None

    @property
    def model_name(self) -> str:
        return self._model

    def is_available(self) -> bool:
        import time

        now = time.monotonic()
        was_online = self._cached_available is not None and self._cached_available[1]
        if (
            self._cached_available is not None
            and (now - self._cached_available[0]) < self._availability_ttl
        ):
            return self._cached_available[1]
        timeout = 3.0 if was_online else 1.5
        status = ollama_server_status(self.base_url, timeout_seconds=timeout)
        ok = status.reachable and status.has_model(self._model)
        if not ok and was_online:
            status = ollama_server_status(self.base_url, timeout_seconds=3.0)
            ok = status.reachable and status.has_model(self._model)
        self._cached_available = (now, ok)
        return ok

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.0,
    ) -> str:
        options: dict[str, Any] = {
            "temperature": temperature,
            "num_ctx": self.num_ctx,
            "num_predict": self.num_predict,
            "num_batch": self.num_batch,
            "repeat_penalty": 1.15,
            "repeat_last_n": 64,
        }
        if self.num_thread is not None and self.num_thread > 0:
            options["num_thread"] = self.num_thread
        if self.cpu_only:
            options["num_gpu"] = 0

        payload: dict[str, Any] = {
            "model": self._model,
            "stream": False,
            "format": "json",
            "keep_alive": "10m",
            "options": options,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        response = _http_json(
            f"{self.base_url}/api/chat",
            payload,
            timeout_seconds=self.timeout_seconds,
        )
        message = response.get("message", {})
        if isinstance(message, Mapping):
            return str(message.get("content") or "")
        return ""


class OllamaToolChat:
    """Multi-turn offline SOC assistant chat with Muharraqi tool execution."""

    def __init__(
        self,
        *,
        model: str = "qwen2.5:3b",
        base_url: str = DEFAULT_OLLAMA_URL,
        cpu_only: bool = True,
        timeout_seconds: float = 180.0,
        max_tool_rounds: int = 4,
        num_ctx: int = 2048,
        num_predict: int = 320,
        keep_alive: str = "10m",
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.cpu_only = cpu_only
        self.timeout_seconds = timeout_seconds
        self.max_tool_rounds = max_tool_rounds
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.keep_alive = keep_alive

    def chat_turn(
        self,
        *,
        messages: Sequence[Mapping[str, Any]],
        system_prompt: str,
        tool_specs: Sequence[ToolSpec],
        execute_tool: Any,
    ) -> OllamaChatResponse:
        """Send conversation + tools to Ollama, executing any requested tools locally."""
        import time

        t0 = time.perf_counter()
        status = ollama_server_status(self.base_url, timeout_seconds=1.5)
        if not status.reachable or not status.has_model(self.model):
            reason = (
                f"خادم Ollama المحلي غير متصل على `{self.base_url}`."
                if not status.reachable
                else f"النموذج `{self.model}` غير محمّل في Ollama. النماذج المتوفرة: "
                + (", ".join(status.installed_models) or "لا يوجد")
            )
            guide = (
                f"{reason}\n\n"
                "لتشغيل المساعد اللغوي أوفلاين:\n"
                "1. ثبّت Ollama وشغّله محلياً.\n"
                f"2. نفّذ الأمر: `ollama pull {self.model}`\n\n"
                "ملاحظة: ما زال بإمكانك استخدام تبويبات **إعادة تشغيل الهجمات** "
                "و**مختبر حقن السجلات** و**التقييم (Ablation)** فوراً باستخدام "
                "محرك Sigma و BM25 وحارس حقن السجلات."
            )
            return OllamaChatResponse(
                reply=guide,
                model=self.model,
                backend="offline_fallback",
                tool_traces=(),
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        convo: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        for m in messages:
            convo.append({"role": str(m.get("role", "user")), "content": str(m.get("content", ""))})

        ollama_tools = specs_to_ollama_tools(tool_specs)
        allowed_names = {s.name for s in tool_specs}
        traces: list[OllamaToolCallTrace] = []
        final_reply = ""
        last_user = next(
            (str(m.get("content", "")) for m in reversed(messages) if str(m.get("role", "")).lower() == "user"),
            "",
        )
        en = not any("\u0600" <= ch <= "\u06ff" for ch in last_user)

        def _timeout_response(exc: BaseException) -> OllamaChatResponse:
            elapsed = (time.perf_counter() - t0) * 1000.0
            _log.warning("Ollama chat_turn failed on %s: %s", self.model, exc)
            if en:
                if traces:
                    msg_text = (
                        f"Ollama (`{self.model}`) timed out after {self.timeout_seconds:.0f}s while "
                        "summarizing, but the local SOC tool(s) completed successfully. "
                        "Review the verified facts above and tool output below."
                    )
                else:
                    msg_text = (
                        f"Ollama (`{self.model}`) timed out after {self.timeout_seconds:.0f}s "
                        "(likely high CPU load or low free RAM on this machine). "
                        "Close heavy apps (e.g., extra browser tabs) or use the Replay/Evaluation tabs."
                    )
            else:
                if traces:
                    msg_text = (
                        f"انتهت مهلة استجابة Ollama (`{self.model}`) بعد {self.timeout_seconds:.0f} ثانية أثناء "
                        "تلخيص النتيجة، لكن أداة الفحص المحلية نُفّذت بنجاح. راجع جدول الحقائق الموثّق أدناه."
                    )
                else:
                    msg_text = (
                        f"انتهت مهلة استجابة Ollama (`{self.model}`) بعد {self.timeout_seconds:.0f} ثانية "
                        "(غالباً بسبب ضغط المعالج أو انخفاض الذاكرة الحرة). "
                        "أغلق البرامج الثقيلة وجرّب مرة أخرى أو استخدم تبويب التدقيق وإعادة التشغيل."
                    )
            return OllamaChatResponse(
                reply=msg_text,
                model=self.model,
                backend="ollama_timeout",
                tool_traces=tuple(traces),
                latency_ms=elapsed,
            )

        for _round in range(self.max_tool_rounds + 1):
            options: dict[str, Any] = {
                "temperature": 0.2,
                "num_ctx": self.num_ctx,
                "num_predict": self.num_predict,
                "repeat_penalty": 1.15,
                "repeat_last_n": 64,
            }
            if self.cpu_only:
                options["num_gpu"] = 0
            payload: dict[str, Any] = {
                "model": self.model,
                "stream": False,
                "keep_alive": self.keep_alive,
                "options": options,
                "messages": convo,
            }
            if ollama_tools and _round < self.max_tool_rounds:
                payload["tools"] = ollama_tools

            try:
                resp = _http_json(
                    f"{self.base_url}/api/chat",
                    payload,
                    timeout_seconds=self.timeout_seconds,
                )
            except urllib.error.HTTPError as exc:
                # Some Ollama models do not support native 'tools' parameter; retry without it.
                if "tools" in payload and exc.code in {400, 404}:
                    payload.pop("tools", None)
                    try:
                        resp = _http_json(
                            f"{self.base_url}/api/chat",
                            payload,
                            timeout_seconds=self.timeout_seconds,
                        )
                    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as retry_exc:
                        return _timeout_response(retry_exc)
                else:
                    return _timeout_response(exc)
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                return _timeout_response(exc)

            msg = resp.get("message", {})
            if not isinstance(msg, Mapping):
                break
            content = str(msg.get("content") or "")
            calls = (
                _extract_tool_calls(msg, allowed_names)
                if _round < self.max_tool_rounds
                else []
            )
            if not calls:
                final_reply = content.strip()
                # Small 1B-3B models occasionally emit an immediate <|im_end|>
                # when given a short prompt alongside many tool schemas. Recover
                # automatically by retrying once without tool schemas.
                if not final_reply and "tools" in payload:
                    retry_options: dict[str, Any] = {
                        "temperature": 0.3,
                        "num_ctx": self.num_ctx,
                        "num_predict": self.num_predict,
                        "repeat_penalty": 1.15,
                        "repeat_last_n": 64,
                    }
                    if self.cpu_only:
                        retry_options["num_gpu"] = 0
                    retry_messages = list(convo)
                    if traces:
                        retry_messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "Summarize the tool output above clearly in English."
                                    if en
                                    else "لخّص نتائج الأدوات السابقة بوضوح بالعربية للمحلل."
                                ),
                            }
                        )
                    try:
                        retry_resp = _http_json(
                            f"{self.base_url}/api/chat",
                            {
                                "model": self.model,
                                "stream": False,
                                "keep_alive": self.keep_alive,
                                "options": retry_options,
                                "messages": retry_messages,
                            },
                            timeout_seconds=self.timeout_seconds,
                        )
                    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as retry_exc:
                        return _timeout_response(retry_exc)
                    retry_msg = retry_resp.get("message", {})
                    if isinstance(retry_msg, Mapping):
                        final_reply = str(retry_msg.get("content") or "").strip()
                break

            convo.append(
                {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": c.id,
                            "type": "function",
                            "function": {"name": c.name, "arguments": dict(c.arguments)},
                        }
                        for c in calls
                    ],
                }
            )
            for call in calls:
                result = execute_tool(call.name, call.arguments)
                traces.append(
                    OllamaToolCallTrace(
                        tool_name=call.name,
                        arguments=dict(call.arguments),
                        result_text=result.text,
                        failed=result.failed,
                    )
                )
                convo.append(
                    {
                        "role": "tool",
                        "name": call.name,
                        "content": result.text[:3500],
                    }
                )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not final_reply:
            if traces:
                final_reply = (
                    f"تم تنفيذ الأداة `{traces[-1].tool_name}` بنجاح. "
                    "افتح قسم «الأدوات التي استدعاها المساعد» أدناه لعرض النتيجة الكاملة."
                )
            else:
                final_reply = (
                    "لم يُرجع النموذج نصاً لهذه الرسالة. جرّب توضيح طلبك "
                    "(مثل: «افحص سجلات Mordor» أو «ابحث في MITRE عن vssadmin»)."
                )
        return OllamaChatResponse(
            reply=final_reply,
            model=self.model,
            backend="ollama",
            tool_traces=tuple(traces),
            latency_ms=elapsed_ms,
        )


@dataclass
class _OllamaRealtimeSession:
    """Text-and-tools :class:`RealtimeSession` backed by localhost Ollama."""

    config: SessionConfig
    base_url: str
    cpu_only: bool = True
    timeout_seconds: float = 120.0
    _queue: asyncio.Queue[SessionEvent | None] = field(default_factory=asyncio.Queue)
    _history: list[dict[str, Any]] = field(default_factory=list)
    _closed: bool = False

    def __post_init__(self) -> None:
        self._history = [{"role": "system", "content": self.config.system_instruction}]

    async def send_audio(self, pcm: bytes) -> None:
        # LocalSOC runs text-first offline without cloud audio APIs.
        _ = pcm

    async def end_audio_turn(self) -> None:
        return None

    async def send_text(self, text: str, *, end_of_turn: bool = True) -> None:
        if self._closed or not text.strip():
            return
        await self._queue.put(UserTranscript(text=text, is_final=True))
        self._history.append({"role": "user", "content": text})
        if end_of_turn:
            await self._generate_next()

    async def send_tool_results(self, invocations: Sequence[ToolInvocation]) -> None:
        if self._closed:
            return
        for inv in invocations:
            self._history.append(
                {
                    "role": "tool",
                    "name": inv.call.name,
                    "content": inv.result.text,
                }
            )
        await self._generate_next()

    async def _generate_next(self) -> None:
        options: dict[str, Any] = {"temperature": 0.1, "num_ctx": 4096}
        if self.cpu_only:
            options["num_gpu"] = 0
        payload: dict[str, Any] = {
            "model": self.config.model,
            "stream": False,
            "options": options,
            "messages": list(self._history),
        }
        if self.config.tools:
            payload["tools"] = specs_to_ollama_tools(self.config.tools)

        try:
            resp = await asyncio.to_thread(
                _http_json,
                f"{self.base_url}/api/chat",
                payload,
                timeout_seconds=self.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001 - surface honest local error to presenter
            _log.warning("Ollama local request failed: %s", exc)
            await self._queue.put(
                AssistantTranscript(
                    text=f"[Ollama Offline] Unable to reach {self.base_url}: {exc}",
                    is_final=True,
                )
            )
            await self._queue.put(TurnComplete())
            return

        msg = resp.get("message", {})
        if not isinstance(msg, Mapping):
            await self._queue.put(TurnComplete())
            return

        content = str(msg.get("content") or "")
        allowed = {spec.name for spec in self.config.tools}
        calls = _extract_tool_calls(msg, allowed)
        if calls:
            self._history.append(
                {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": c.id,
                            "type": "function",
                            "function": {"name": c.name, "arguments": dict(c.arguments)},
                        }
                        for c in calls
                    ],
                }
            )
            await self._queue.put(ToolCallsRequested(calls=tuple(calls)))
            return

        self._history.append({"role": "assistant", "content": content})
        if content:
            await self._queue.put(AssistantTranscript(text=content, is_final=True))
        await self._queue.put(TurnComplete())

    async def close(self) -> None:
        self._closed = True
        await self._queue.put(None)

    async def events(self) -> AsyncIterator[SessionEvent]:
        while True:
            item = await self._queue.get()
            if item is None:
                return
            yield item


class OllamaRealtimeClient:
    """Offline :class:`RealtimeClient` talking directly to localhost Ollama."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OLLAMA_URL,
        cpu_only: bool = True,
        timeout_seconds: float = 120.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.cpu_only = cpu_only
        self.timeout_seconds = timeout_seconds

    @contextlib.asynccontextmanager
    async def connect(self, config: SessionConfig) -> AsyncIterator[RealtimeSession]:
        session = _OllamaRealtimeSession(
            config=config,
            base_url=self.base_url,
            cpu_only=self.cpu_only,
            timeout_seconds=self.timeout_seconds,
        )
        try:
            yield session
        finally:
            await session.close()
