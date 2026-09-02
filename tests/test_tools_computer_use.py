"""The computer_use tool: OpenAI's sighted desktop operator.

Every seam is faked - no network call is made, no real mouse moves, and no
screenshot is taken. What is tested is the LOOP (screenshot in, actions out,
actions executed, result screenshot back) and the VOICE around it: the tool
answers at once, narrates working turns, and speaks the outcome - because a
run takes minutes and a mute assistant was the bug that prompted all this.
"""

from __future__ import annotations

from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.computer_use import tool as cua_module
from muharraqi.tools.computer_use.tool import computer_use
from muharraqi.tools.context import ToolContext


def _context(alerts: list[str] | None = None) -> ToolContext:
    return ToolContext(
        presenter=RecordingPresenter(),
        system_message=alerts.append if alerts is not None else None,
    )


def _click(call_id: str = "call_1", **extra: Any) -> dict[str, Any]:
    """A GA-shaped computer_call: actions batched in a list."""
    return {
        "id": "resp_1",
        "output": [
            {
                "type": "computer_call",
                "call_id": call_id,
                "actions": [{"type": "click", "x": 100, "y": 200, "button": "left"}],
                "pending_safety_checks": [],
                **extra,
            }
        ],
    }


def _report(text: str) -> dict[str, Any]:
    return {
        "id": "resp_2",
        "output": [
            {"type": "message", "content": [{"type": "output_text", "text": text}]}
        ],
    }


def _wire(
    monkeypatch: pytest.MonkeyPatch, responses: list[dict[str, Any]]
) -> dict[str, list[Any]]:
    """Fake every seam; returns what the tool actually did."""
    seen: dict[str, list[Any]] = {"payloads": [], "performed": []}
    feed = iter(responses)

    monkeypatch.setattr(cua_module, "openai_keys", lambda: ["sk-test"])
    monkeypatch.setattr(cua_module, "_capture", lambda: (b"png-bytes", 1920, 1080))

    def fake_request(key: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert key == "sk-test"
        seen["payloads"].append(payload)
        return next(feed)

    def fake_perform(action: Any, width: int, height: int) -> str:
        seen["performed"].append(dict(action))
        return f"did {action.get('type')}"

    monkeypatch.setattr(cua_module, "_request", fake_request)
    monkeypatch.setattr(cua_module, "_perform", fake_perform)
    monkeypatch.setattr(cua_module.time, "sleep", lambda seconds: None)
    return seen


def _operate(task: str = "do it", *, confirmed: bool = False, budget: int = 15,
             context: ToolContext | None = None) -> tuple[bool, str]:
    return cua_module._operate(task, confirmed, budget, "sk-test", context or _context())


# ── the immediate answer and the voice around the run ────────────────────────


def test_the_call_answers_at_once_and_the_outcome_is_spoken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole point: no minutes of silence. The tool returns immediately,
    and the finished run arrives as a spoken [SYSTEM_ALERT]."""
    _wire(monkeypatch, [_click(), _report("Notepad is open with the note saved.")])
    monkeypatch.setattr(cua_module, "_spawn", lambda target: target())  # run inline
    alerts: list[str] = []

    result = computer_use({"task": "open notepad and write hi"}, _context(alerts))

    assert not result.failed
    assert "taking control" in result.text
    finals = [a for a in alerts if "Computer task finished" in a]
    assert len(finals) == 1
    assert "Notepad is open" in finals[0]
    assert not cua_module._busy.locked(), "the hands must be free again"


def test_a_failed_run_is_spoken_too_never_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cua_module, "openai_keys", lambda: ["sk-test"])
    monkeypatch.setattr(cua_module, "_capture", lambda: (b"png", 1920, 1080))

    def explode(key: str, payload: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("insufficient_quota: you have run out of credits")

    monkeypatch.setattr(cua_module, "_request", explode)
    monkeypatch.setattr(cua_module, "_spawn", lambda target: target())
    alerts: list[str] = []

    result = computer_use({"task": "open notepad"}, _context(alerts))

    assert not result.failed  # the START succeeded; the run itself failed
    assert any(
        "Computer task stopped" in a and "insufficient_quota" in a for a in alerts
    )
    assert not cua_module._busy.locked()


def test_working_turns_are_narrated(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, [_click(), _report("Done.")])
    alerts: list[str] = []

    ok, _text = _operate(context=_context(alerts))

    assert ok
    progress = [a for a in alerts if "Computer-use progress" in a]
    assert len(progress) == 1
    assert "clicking" in progress[0]


def test_a_looking_only_turn_stays_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Silence beats noise: a screenshot/wait turn is not worth a sentence."""
    looking = {
        "id": "resp_1",
        "output": [
            {
                "type": "computer_call",
                "call_id": "call_1",
                "actions": [{"type": "screenshot"}, {"type": "wait"}],
            }
        ],
    }
    _wire(monkeypatch, [looking, _report("Done.")])
    alerts: list[str] = []

    ok, _text = _operate(context=_context(alerts))

    assert ok
    assert not any("progress" in a.lower() for a in alerts)


def test_only_one_pair_of_hands(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, [])
    assert cua_module._busy.acquire(blocking=False)
    try:
        result = computer_use({"task": "open notepad"}, _context())
        assert result.failed
        assert "already busy" in result.text
    finally:
        cua_module._busy.release()


# ── honest refusals before anything moves ────────────────────────────────────


def test_no_key_is_one_honest_sentence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cua_module, "openai_keys", lambda: [])
    result = computer_use({"task": "open notepad"}, _context())
    assert result.failed
    assert "OPENAI_API_KEY" in result.text


def test_an_empty_task_never_touches_the_mouse(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _wire(monkeypatch, [])
    result = computer_use({"task": "  "}, _context())
    assert result.failed
    assert seen["performed"] == []


# ── the loop itself ──────────────────────────────────────────────────────────


def test_the_loop_acts_then_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    """One click asked for, one click done, then the model's own report."""
    seen = _wire(monkeypatch, [_click(), _report("Notepad is open with the note saved.")])

    ok, text = _operate("open notepad and write hi")

    assert ok
    assert "Notepad is open" in text
    assert "did click" in text  # the action trace is part of the answer
    assert seen["performed"] == [
        {"type": "click", "x": 100, "y": 200, "button": "left"}
    ]
    # The follow-up must continue the same conversation and answer the call.
    follow_up = seen["payloads"][1]
    assert follow_up["previous_response_id"] == "resp_1"
    assert follow_up["input"][0]["type"] == "computer_call_output"
    assert follow_up["input"][0]["call_id"] == "call_1"
    assert "screenshot" in follow_up["input"][0]["output"]["type"]


def test_the_first_request_carries_the_screen_and_the_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _wire(monkeypatch, [_report("Nothing to do.")])
    _operate("read the screen")
    opening = seen["payloads"][0]
    assert opening["model"] == cua_module._MODEL
    assert opening["tools"] == [{"type": "computer"}]  # the GA tool shape
    assert "truncation" not in opening  # a preview-era parameter; GA dropped it
    content = opening["input"][0]["content"]
    assert any("read the screen" in c.get("text", "") for c in content)
    assert any(c.get("type") == "input_image" for c in content)


def test_a_ga_batch_runs_every_action_in_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    batch = {
        "id": "resp_1",
        "output": [
            {
                "type": "computer_call",
                "call_id": "call_1",
                "actions": [
                    {"type": "click", "x": 10, "y": 20},
                    {"type": "type", "text": "hello"},
                    {"type": "keypress", "keys": ["ENTER"]},
                ],
            }
        ],
    }
    seen = _wire(monkeypatch, [batch, _report("Typed and sent.")])

    ok, _text = _operate("say hello")

    assert ok
    assert [a["type"] for a in seen["performed"]] == ["click", "type", "keypress"]


def test_a_preview_shaped_single_action_still_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tolerance: the retired preview sent one `action`, not `actions`."""
    old_shape = {
        "id": "resp_1",
        "output": [
            {
                "type": "computer_call",
                "call_id": "call_1",
                "action": {"type": "click", "x": 5, "y": 5},
            }
        ],
    }
    seen = _wire(monkeypatch, [old_shape, _report("Clicked.")])

    ok, _text = _operate("click it")

    assert ok
    assert seen["performed"] == [{"type": "click", "x": 5, "y": 5}]


def test_a_safety_check_stops_the_hand_unless_confirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flagged = _click()
    flagged["output"][0]["pending_safety_checks"] = [
        {"id": "sc_1", "code": "malicious_instructions", "message": "This may be risky."}
    ]
    seen = _wire(monkeypatch, [flagged])

    ok, text = _operate("do the risky thing")

    assert not ok
    assert "safety check" in text
    assert "This may be risky." in text
    assert seen["performed"] == [], "a flagged action must never run unconfirmed"


def test_a_confirmed_run_acknowledges_the_safety_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flagged = _click()
    flagged["output"][0]["pending_safety_checks"] = [
        {"id": "sc_1", "code": "malicious_instructions", "message": "Risky."}
    ]
    seen = _wire(monkeypatch, [flagged, _report("Done.")])

    ok, _text = _operate("do it", confirmed=True)

    assert ok
    assert len(seen["performed"]) == 1
    acked = seen["payloads"][1]["input"][0]["acknowledged_safety_checks"]
    assert acked[0]["id"] == "sc_1"


def test_running_out_of_steps_is_admitted_not_papered_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _wire(monkeypatch, [_click(f"call_{n}") for n in range(3)])

    ok, text = _operate("endless", budget=3)

    assert not ok
    assert "budget" in text
    assert len(seen["performed"]) == 3


def test_a_missing_model_explains_the_rename_treadmill_not_a_raw_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Seen live: OpenAI retired computer-use-preview mid-2026 and the 404
    read like a tier gate. If the model name goes stale again, the spoken
    answer must say what actually happened."""
    monkeypatch.setattr(cua_module, "_capture", lambda: (b"png", 1920, 1080))

    def gone(key: str, payload: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("Error code: 404 - Model not found gpt-5.6")

    monkeypatch.setattr(cua_module, "_request", gone)

    ok, text = _operate("open notepad")

    assert not ok
    assert "was not found" in text
    assert "renames" in text
    assert "404" not in text
