"""Sighted desktop control: OpenAI's computer-use model driving this machine.

Where ``computer_control`` is blind hands (press this hotkey, click here),
this tool is an operator with eyes: it screenshots the desktop, sends the
image to OpenAI's computer-use integration, executes the clicks/typing/
scrolling the model asks for, screenshots again, and loops until the task is
done or the action budget runs out.

It answers AT ONCE and works in the background, because the run takes
minutes and a voice assistant must not go mute for minutes: the tool call
returns immediately (so the assistant says it is starting), each working
turn is narrated through a spoken ``[SYSTEM_ALERT]``, and the final outcome
arrives the same way. That channel wakes a push-to-talk session when needed,
so the report is spoken even if the session that started the task has long
idled out - a function response held open for the whole run would simply be
lost with it.

Scope is DESKTOP ONLY by the owner's order: anything on the web belongs to
``browser_control`` (Playwright), which is faster, steadier, and does not
move the real mouse.

Safety posture:
* pyautogui's corner failsafe stays ON here - flinging the mouse into a
  corner aborts the run. (``computer_control`` disables it for single
  deliberate actions; an autonomous loop must stay interruptible.)
* A ``pending_safety_check`` from the service stops the run and is reported
  honestly; it is acknowledged only when the call carried ``confirm='yes'``,
  i.e. the user already said to proceed.
* One run at a time: a second request while the hands are busy is refused,
  not queued behind an invisible mouse fight.

Needs the ``operator`` extra (openai + pyautogui) and ``OPENAI_API_KEY`` in
``.env``. Missing either is one honest sentence, never a mime.
"""

from __future__ import annotations

import base64
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from muharraqi.config.keys import openai_keys
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_INSTALL_HINT = (
    "The computer-use operator is not installed. Install it with: "
    "pip install -e .[operator]"
)
_NO_KEY = (
    "No OpenAI key is configured, so I cannot use the computer-use model. "
    "Set OPENAI_API_KEY in .env."
)

#: The GA computer-use integration (2026): mainline gpt-5.6 with the plain
#: "computer" tool. The old dedicated "computer-use-preview" model was
#: RETIRED on 2026-07-23 - its 404 is why this tool once looked tier-gated.
_MODEL = "gpt-5.6"
_DEFAULT_STEPS = 15
_MAX_STEPS = 40
#: Wheel notches per ~100 px of requested scroll - Windows scrolls in notches.
_SCROLL_PIXELS_PER_NOTCH = 100

#: Only one pair of hands. Held for the whole background run.
_busy = threading.Lock()

#: The service names keys its own way; pyautogui has its own vocabulary.
_KEY_MAP = {
    "arrowdown": "down",
    "arrowup": "up",
    "arrowleft": "left",
    "arrowright": "right",
    "cmd": "win",
    "super": "win",
    "meta": "win",
    "option": "alt",
    "esc": "escape",
    "return": "enter",
    "pageup": "pgup",
    "pagedown": "pgdn",
}

#: How an action reads when spoken mid-run. ``None`` means not worth a word.
_NARRATION_VERBS: dict[str, str | None] = {
    "click": "clicking",
    "double_click": "clicking",
    "type": "typing",
    "keypress": "pressing keys",
    "scroll": "scrolling",
    "drag": "dragging",
    "move": None,
    "wait": None,
    "screenshot": None,
}


# ── injectable seams (tests replace these; nothing real moves) ───────────────


def _request(key: str, payload: dict[str, Any]) -> dict[str, Any]:
    """One Responses API call, returned as a plain dict."""
    from openai import OpenAI

    client = OpenAI(api_key=key)
    return client.responses.create(**payload).model_dump()


def _capture() -> tuple[bytes, int, int]:
    """A PNG of the whole screen, plus its pixel size."""
    import io

    import pyautogui

    image = pyautogui.screenshot()
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue(), image.width, image.height


def _perform(action: Mapping[str, Any], shot_width: int, shot_height: int) -> str:
    """Execute one model-requested action; returns a short spoken trace.

    Coordinates arrive in screenshot pixels; on a DPI-scaled Windows desktop
    pyautogui's logical grid can be smaller, so every point is rescaled.
    """
    import pyautogui

    pyautogui.FAILSAFE = True  # the corner stays an abort switch in a loop

    logical_width, logical_height = pyautogui.size()
    scale_x = logical_width / shot_width if shot_width else 1.0
    scale_y = logical_height / shot_height if shot_height else 1.0

    def point(x: Any, y: Any) -> tuple[int, int]:
        px = min(max(int(float(x) * scale_x), 0), logical_width - 1)
        py = min(max(int(float(y) * scale_y), 0), logical_height - 1)
        return px, py

    kind = str(action.get("type", ""))

    if kind == "click":
        x, y = point(action.get("x", 0), action.get("y", 0))
        button = str(action.get("button", "left"))
        if button not in {"left", "right", "middle"}:
            button = "left"
        # GA mouse actions may carry modifier keys to hold during the click.
        modifiers = [
            _KEY_MAP.get(str(k).lower(), str(k).lower())
            for k in (action.get("keys") or [])
        ]
        for key in modifiers:
            pyautogui.keyDown(key)
        try:
            pyautogui.click(x, y, button=button)
        finally:
            for key in reversed(modifiers):
                pyautogui.keyUp(key)
        held = ("+".join(modifiers) + "+") if modifiers else ""
        return f"{held}{button}-clicked at ({x}, {y})"
    if kind == "double_click":
        x, y = point(action.get("x", 0), action.get("y", 0))
        pyautogui.doubleClick(x, y)
        return f"double-clicked at ({x}, {y})"
    if kind == "move":
        x, y = point(action.get("x", 0), action.get("y", 0))
        pyautogui.moveTo(x, y)
        return f"moved to ({x}, {y})"
    if kind == "scroll":
        x, y = point(action.get("x", 0), action.get("y", 0))
        pyautogui.moveTo(x, y)
        delta = float(action.get("scroll_y", 0))
        notches = int(delta / _SCROLL_PIXELS_PER_NOTCH)
        if not notches and delta:
            notches = 1 if delta > 0 else -1
        if notches:
            pyautogui.scroll(-notches)  # the service's positive Y means down
        return f"scrolled {'down' if delta > 0 else 'up'} at ({x}, {y})"
    if kind == "keypress":
        keys = [
            _KEY_MAP.get(str(k).lower(), str(k).lower())
            for k in (action.get("keys") or [])
        ]
        if not keys:
            return "keypress with no keys - skipped"
        if len(keys) == 1:
            pyautogui.press(keys[0])
        else:
            pyautogui.hotkey(*keys)
        return "pressed " + "+".join(keys)
    if kind == "type":
        text = str(action.get("text", ""))
        if all(ord(ch) < 128 for ch in text):
            pyautogui.typewrite(text, interval=0.01)
            return f"typed {len(text)} character(s)"
        # Arabic (or any non-ASCII) cannot go through typewrite; paste it.
        try:
            import pyperclip

            pyperclip.copy(text)
            pyautogui.hotkey("ctrl", "v")
            return f"pasted {len(text)} character(s) (non-ASCII text)"
        except ImportError:
            return "SKIPPED typing: the text is non-ASCII and pyperclip is not installed"
    if kind == "drag":
        path: list[tuple[int, int]] = []
        for p in action.get("path") or []:
            # GA sends [x, y] pairs; the retired preview sent {x, y} dicts.
            if isinstance(p, Mapping):
                path.append(point(p.get("x", 0), p.get("y", 0)))
            elif isinstance(p, (list, tuple)) and len(p) >= 2:
                path.append(point(p[0], p[1]))
        if len(path) < 2:
            return "drag with no path - skipped"
        pyautogui.moveTo(*path[0])
        pyautogui.mouseDown()
        try:
            for x, y in path[1:]:
                pyautogui.moveTo(x, y, duration=0.1)
        finally:
            pyautogui.mouseUp()
        return f"dragged from {path[0]} to {path[-1]}"
    if kind == "wait":
        time.sleep(1.0)
        return "waited a second"
    if kind == "screenshot":
        return "looked at the screen"
    return f"unknown action {kind!r} - skipped"


def _spawn(target: Callable[[], None]) -> None:
    """Start the background run. Injectable so tests run it inline."""
    threading.Thread(target=target, name="computer-use", daemon=True).start()


# ── response plumbing ────────────────────────────────────────────────────────


def _tool_config() -> list[dict[str, Any]]:
    # GA reads the screen size from the screenshot itself; no dimensions,
    # no environment, no truncation parameter.
    return [{"type": "computer"}]


def _screenshot_payload(png: bytes) -> dict[str, Any]:
    return {
        "type": "computer_screenshot",
        "image_url": "data:image/png;base64," + base64.b64encode(png).decode("ascii"),
        "detail": "original",
    }


def _computer_call(response: Mapping[str, Any]) -> dict[str, Any] | None:
    for item in response.get("output") or []:
        if isinstance(item, Mapping) and item.get("type") == "computer_call":
            return dict(item)
    return None


def _call_actions(call: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The call's actions - GA batches them in ``actions``; the retired
    preview sent a single ``action``. Read both, so a rollback or an old
    cassette cannot crash the loop."""
    batched = call.get("actions")
    if isinstance(batched, list):
        return [dict(a) for a in batched if isinstance(a, Mapping)]
    single = call.get("action")
    return [dict(single)] if isinstance(single, Mapping) else []


def _spoken_text(response: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for item in response.get("output") or []:
        if not isinstance(item, Mapping) or item.get("type") != "message":
            continue
        for chunk in item.get("content") or []:
            if isinstance(chunk, Mapping) and chunk.get("type") == "output_text":
                text = str(chunk.get("text", "")).strip()
                if text:
                    parts.append(text)
    return " ".join(parts)


def _turn_narration(response: Mapping[str, Any], actions: list[dict[str, Any]]) -> str:
    """What to SAY about this working turn.

    The model's own words when it offered any (that is real narration), else
    the gist of what the batch is about to do; empty when the turn is just
    looking or waiting - silence beats noise."""
    speech = _spoken_text(response)
    if speech:
        return speech[:200]
    verbs: list[str] = []
    for action in actions:
        verb = _NARRATION_VERBS.get(str(action.get("type", "")))
        if verb and verb not in verbs:
            verbs.append(verb)
    return " and ".join(verbs)


# ── the run itself ───────────────────────────────────────────────────────────


def _operate(
    task: str, confirmed: bool, budget: int, key: str, context: ToolContext
) -> tuple[bool, str]:
    """The whole sighted loop; returns (ok, spoken summary).

    Runs on a worker thread; every turn worth mentioning is narrated through
    ``context.alert`` so the assistant keeps talking while the hands work.
    """
    try:
        png, width, height = _capture()
    except ImportError:
        return False, _INSTALL_HINT
    except Exception as exc:  # noqa: BLE001 - a broken screen grab is the finding
        return False, f"Could not capture the screen: {exc}"

    payload: dict[str, Any] = {
        "model": _MODEL,
        "tools": _tool_config(),
        "input": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "input_text",
                        "text": (
                            "You are operating a real Windows desktop for its "
                            "owner. Complete this task using desktop "
                            "applications only, then describe the outcome: "
                            + task
                        ),
                    },
                    {
                        "type": "input_image",
                        "image_url": "data:image/png;base64,"
                        + base64.b64encode(png).decode("ascii"),
                    },
                ],
            }
        ],
    }

    trace: list[str] = []
    for _turn in range(budget):
        try:
            response = _request(key, payload)
        except ImportError:
            return False, _INSTALL_HINT
        except Exception as exc:  # noqa: BLE001 - the API's refusal is the honest answer
            message = str(exc)
            if "Model not found" in message or "model_not_found" in message:
                return False, (
                    f"OpenAI says the model {_MODEL!r} was not found for "
                    "this key. OpenAI renames these models between releases "
                    "(computer-use-preview was retired 2026-07-23) - check "
                    "the current computer-use guide for today's model name."
                )
            return False, f"The computer-use service refused or failed: {message}"

        call = _computer_call(response)
        if call is None:
            summary = _spoken_text(response) or "The model ended without a report."
            done = (
                f" ({len(trace)} action(s): " + "; ".join(trace) + ")" if trace else ""
            )
            return True, summary + done

        checks = [check for check in (call.get("pending_safety_checks") or []) if check]
        if checks and not confirmed:
            worry = "; ".join(
                str(check.get("message", check.get("code", "unspecified")))
                for check in checks
                if isinstance(check, Mapping)
            )
            return False, (
                "I stopped before acting: the service raised a safety check - "
                f"{worry}. Ask me again with explicit confirmation if you "
                "want me to proceed."
            )

        actions = _call_actions(call)
        narration = _turn_narration(response, actions)
        if narration:
            context.alert(
                "[SYSTEM_ALERT] Computer-use progress (say it in a few words): "
                + narration
            )

        # GA batches several actions in one call; each one still counts
        # against the budget, so a chatty batch cannot blow past it.
        for action in actions:
            if len(trace) >= budget:
                done = "; ".join(trace)
                return False, (
                    f"I hit my {budget}-action budget mid-task. Done so far: "
                    f"{done}. Ask again with a higher max_steps to push on."
                )
            try:
                did = _perform(action, width, height)
            except ImportError:
                return False, _INSTALL_HINT
            except Exception as exc:  # noqa: BLE001 - includes the corner failsafe abort
                aborted = type(exc).__name__ == "FailSafeException"
                reason = (
                    "aborted by the corner failsafe (you flung the mouse)"
                    if aborted
                    else f"action {action.get('type')!r} failed: {exc}"
                )
                done = "; ".join(trace) or "nothing yet"
                return False, f"Stopped mid-task - {reason}. Done so far: {done}."
            trace.append(did)
            context.log(f"computer_use: {did}")
            time.sleep(0.15)

        time.sleep(0.4)  # let the UI settle before the next look
        try:
            png, width, height = _capture()
        except Exception as exc:  # noqa: BLE001 - a broken screen grab is the finding
            return False, f"Lost sight of the screen mid-task: {exc}"

        output: dict[str, Any] = {
            "type": "computer_call_output",
            "call_id": call.get("call_id"),
            "output": _screenshot_payload(png),
        }
        if checks:  # only reachable when confirmed
            output["acknowledged_safety_checks"] = checks
        payload = {
            "model": _MODEL,
            "tools": _tool_config(),
            "previous_response_id": response.get("id"),
            "input": [output],
        }

    done = "; ".join(trace) or "nothing"
    return False, (
        f"I ran out of my {budget}-action budget before the task finished. "
        f"Done so far: {done}. Ask again with a higher max_steps to push on."
    )


def _run_in_background(
    task: str, confirmed: bool, budget: int, key: str, context: ToolContext
) -> None:
    """The thread body: run, then SPEAK the outcome - success or not."""
    try:
        ok, summary = _operate(task, confirmed, budget, key, context)
    except Exception as exc:  # noqa: BLE001 - a crash must be spoken, never swallowed
        ok, summary = False, f"the run crashed unexpectedly: {exc}"
    finally:
        _busy.release()
    prefix = (
        "[SYSTEM_ALERT] Computer task finished: "
        if ok
        else "[SYSTEM_ALERT] Computer task stopped: "
    )
    context.alert(prefix + summary)


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "task": {
            "type": "STRING",
            "description": (
                "The desktop task, concretely: what to open, click, type, and "
                "what done looks like."
            ),
        },
        "confirm": {
            "type": "STRING",
            "description": (
                "'yes' ONLY if the user already approved proceeding past a "
                "safety warning this task previously stopped on."
            ),
        },
        "max_steps": {
            "type": "NUMBER",
            "description": "Optional cap on actions (default 15, max 40).",
        },
    },
    "required": ["task"],
}


@tool(
    name="computer_use",
    description=(
        "Operate the computer BY SIGHT to finish a whole desktop task: it "
        "screenshots the screen, and OpenAI's computer-use model clicks, "
        "types, and scrolls step by step until done - e.g. 'open Notepad and "
        "write a note', 'change a setting in an app', 'find the export "
        "button in this program and press it'. It answers AT ONCE and works "
        "in the background: progress and the final outcome arrive as "
        "[SYSTEM_ALERT] messages to speak - never call it again to check on "
        "a running task. DESKTOP APPS ONLY: for anything on the web (sites, "
        "searches, web forms) use browser_control instead. For one blind "
        "keystroke or click, computer_control is cheaper. The real mouse "
        "moves; the user can abort by flinging the cursor into a screen "
        "corner."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def computer_use(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    task = str(arguments.get("task") or "").strip()
    if not task:
        return ToolResult.failure("I need the task spelled out before I touch the mouse.")
    confirmed = str(arguments.get("confirm") or "").strip().lower() == "yes"
    try:
        budget = int(float(arguments.get("max_steps") or _DEFAULT_STEPS))
    except (TypeError, ValueError):
        budget = _DEFAULT_STEPS
    budget = max(1, min(budget, _MAX_STEPS))

    keys = openai_keys()
    if not keys:
        return ToolResult.failure(_NO_KEY)

    # Pre-flight the screen grab HERE so a missing extra is a synchronous,
    # honest answer instead of a background apology.
    try:
        _capture()
    except ImportError:
        return ToolResult.failure(_INSTALL_HINT)
    except Exception as exc:  # noqa: BLE001 - a broken screen grab is the finding
        return ToolResult.failure(f"Could not capture the screen: {exc}")

    if not _busy.acquire(blocking=False):
        return ToolResult.failure(
            "My hands are already busy with a computer task. Wait for its "
            "spoken report, or ask me what I am doing."
        )
    try:
        _spawn(
            lambda: _run_in_background(task, confirmed, budget, keys[0], context)
        )
    except Exception as exc:  # noqa: BLE001 - a thread that never started must free the hands
        _busy.release()
        return ToolResult.failure(f"Could not start the background run: {exc}")

    return ToolResult.ok(
        f"Started: I am taking control of the mouse and keyboard now to {task}. "
        "I will narrate as I go and announce the result. The user can abort "
        "any time by flinging the mouse into a screen corner."
    )
