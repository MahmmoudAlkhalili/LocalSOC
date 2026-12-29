"""Offline contracts: real observation seams, safety, cancellation and verification."""

from __future__ import annotations

import io
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from PIL import Image

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.android_control import tool as adbctl
from muharraqi.tools.android_task import actions, profiles, runner, vision
from muharraqi.tools.android_task.tool import android_task
from muharraqi.tools.context import ToolContext


def observation(label="Search", signature="one"):
    image = Image.new("RGB", (100, 200), "white")
    buffer = io.BytesIO()
    image.save(buffer, "JPEG")
    return actions.Observation(
        "com.android.chrome/Main",
        label,
        {
            "1": {
                "label": label,
                "bounds": (10, 20, 50, 60),
                "editable": False,
                "focused": False,
                "resource": "search",
            }
        },
        signature,
        buffer.getvalue(),
        (100, 200),
        (200, 400),
        [],
        False,
        time.monotonic(),
    )


def decision(action="tap", **kwargs):
    return {"action": action, "risk": "navigation", "reason": "اختبار", "control_id": "1", **kwargs}


@pytest.fixture
def rig(monkeypatch):
    manager = runner.TaskManager()
    monkeypatch.setattr(runner, "gemini_keys", lambda: ["test-key"])
    monkeypatch.setattr(adbctl, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(adbctl, "_select_device", lambda adb, serial: "test-phone")
    monkeypatch.setattr(
        adbctl, "_launcher_components", lambda *args: {"com.android.chrome": "chrome/Main"}
    )
    monkeypatch.setattr(actions, "observe", lambda *args: observation())
    monkeypatch.setattr(manager, "_save_report", lambda job: None)
    monkeypatch.setattr(vision, "verify", lambda *args: (True, "ظهر المطلوب على الشاشة"))
    calls = []
    monkeypatch.setattr(actions, "perform", lambda *args: calls.append(args[2]))
    yield manager, calls
    manager.stop_all()
    for job in manager.jobs.values():
        job.thread.join(3)
        assert not job.thread.is_alive()


def start(manager, max_steps=6):
    state = manager.start("ابحث عن الطبيعة", "", max_steps, ToolContext(RecordingPresenter()))
    return manager.jobs[state["id"]]


def wait_state(job, state):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if job.state == state:
            return
        time.sleep(0.01)
    pytest.fail(f"expected {state}, found {job.state}: {job.message}")


def test_observe_act_observe_verify(rig, monkeypatch):
    manager, calls = rig
    plans = iter([decision(), decision("done")])
    monkeypatch.setattr(vision, "plan", lambda *args: next(plans))
    job = start(manager)
    job.thread.join(4)
    assert job.state == "completed"
    assert [c["action"] for c in calls] == ["tap"]
    assert [e["event"] for e in job.history] == ["action", "verification"]
    result = job.view()
    assert result["verified"] is True
    assert result["verification"]["image_version"] == job.image_version
    assert result["verification"]["evidence"]


def test_planners_done_is_not_completion(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(vision, "plan", lambda *args: decision("done"))
    monkeypatch.setattr(vision, "verify", lambda *args: (False, "غير مؤكد"))
    job = start(manager, max_steps=2)
    job.thread.join(3)
    assert job.state == "blocked"
    assert calls == []


def test_stale_element_is_never_tapped(rig, monkeypatch):
    manager, calls = rig
    screens = iter([observation(), observation("Send", "two")])
    monkeypatch.setattr(actions, "observe", lambda *args: next(screens))
    monkeypatch.setattr(vision, "plan", lambda *args: decision())
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert calls == []
    assert job.history[0]["event"] == "stale"


def test_stop_during_model_response_prevents_late_tap(rig, monkeypatch):
    manager, calls = rig
    entered, finish = threading.Event(), threading.Event()

    def planner(*args):
        entered.set()
        assert finish.wait(3)
        return decision()

    monkeypatch.setattr(vision, "plan", planner)
    job = start(manager)
    assert entered.wait(2)
    manager.stop_job(job.id)
    finish.set()
    job.thread.join(3)
    assert job.state == "stopped"
    assert calls == []


def test_sensitive_step_requires_one_use_user_confirmation(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(actions, "observe", lambda *args: observation("Send"))
    plans = iter([decision(), decision("done")])
    monkeypatch.setattr(vision, "plan", lambda *args: next(plans))
    job = start(manager)
    wait_state(job, "waiting_confirmation")
    assert not calls
    assert "token" not in manager.status(job.id)["pending"]
    token = manager.status(job.id, trusted=True)["pending"]["token"]
    with pytest.raises(ValueError):
        manager.approve(job.id, "wrong")
    manager.approve(job.id, token)
    with pytest.raises(ValueError):
        manager.approve(job.id, token)
    job.thread.join(4)
    assert job.state == "completed"
    assert len(calls) == 1


def test_approval_invalidated_by_changed_screen(rig, monkeypatch):
    manager, calls = rig
    current = [observation("Send")]
    monkeypatch.setattr(actions, "observe", lambda *args: current[0])
    monkeypatch.setattr(vision, "plan", lambda *args: decision())
    job = start(manager, max_steps=1)
    wait_state(job, "waiting_confirmation")
    token = manager.status(job.id, trusted=True)["pending"]["token"]
    current[0] = observation("Send", "different-recipient")
    manager.approve(job.id, token)
    job.thread.join(3)
    assert calls == []
    assert job.state == "blocked"
    assert any(e["event"] == "stale" for e in job.history)


def test_pending_stop_clears_confirmation_and_releases_phone(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(vision, "plan", lambda *args: decision(risk="commit"))
    job = start(manager)
    wait_state(job, "waiting_confirmation")
    with pytest.raises(actions.Blocked):
        start(manager)
    assert adbctl._CONTROL_LOCK.locked()
    manager.stop_job(job.id)
    job.thread.join(3)
    assert job.state == "stopped" and job.pending is None and not calls
    assert not adbctl._CONTROL_LOCK.locked()


def test_low_level_command_checks_cancellation_before_subprocess(monkeypatch):
    calls = []
    monkeypatch.setattr(adbctl.subprocess, "run", lambda *a, **k: calls.append(a))
    token = adbctl._ACTION_CANCELLED.set(lambda: True)
    try:
        with pytest.raises(adbctl.AdbControlError, match="stopped"):
            adbctl._run_adb(Path("adb"), ["shell", "input", "tap", "1", "2"])
    finally:
        adbctl._ACTION_CANCELLED.reset(token)
    assert not calls


@pytest.mark.parametrize("label", ["Send", "Post", "إرسال", "اعجاب", "Follow", "Delete"])
def test_backend_detects_commits_even_if_planner_mislabels_risk(label):
    d = actions.validate(decision(label="Search"), observation(label))
    assert d["label"] == label
    assert actions.needs_confirmation(d)


@pytest.mark.parametrize(
    "d",
    [
        decision("shell"),
        decision(control_id="999"),
        decision("tap_point", x=-1, y=20, label="Play"),
        decision("key", key="POWER"),
        decision("open_url", url="javascript:alert(1)"),
        decision(risk="safe"),
    ],
)
def test_invalid_planner_actions_cannot_reach_adb(d):
    with pytest.raises((actions.Blocked, adbctl.AdbControlError)):
        actions.validate(d, observation())


def test_coordinate_scaling_and_bounds(monkeypatch):
    calls = []
    from muharraqi.core.tools import ToolResult

    monkeypatch.setattr(
        adbctl, "_android_control", lambda args, ctx: calls.append(args) or ToolResult.ok("tapped")
    )
    obs = observation()
    d = actions.validate(decision("tap_point", x=50, y=100, label="Play"), obs)
    actions.perform(Path("adb"), "phone", d, obs, ToolContext(RecordingPresenter()))
    assert calls[0]["x"] == 100 and calls[0]["y"] == 200


def test_visual_point_must_remain_in_same_image_region():
    old = observation()
    d = decision("tap_point", x=50, y=100, label="Play")
    assert actions.still_grounded(old, old, d)
    image = Image.new("RGB", (100, 200), "black")
    buffer = io.BytesIO()
    image.save(buffer, "JPEG")
    assert not actions.still_grounded(old, replace(old, image=buffer.getvalue()), d)


def test_unknown_visual_controls_and_enter_need_approval():
    assert actions.needs_confirmation(decision("tap_point", label="heart"))
    assert actions.needs_confirmation(decision("key", key="ENTER"))
    assert not actions.needs_confirmation(decision("tap_point", label="Skip ad"))


def test_skip_visual_audit_requires_actual_ad_evidence(monkeypatch):
    monkeypatch.setattr(
        vision,
        "request_json",
        lambda *a: {"grounded": True, "navigation_only": True, "ad_skip": False},
    )
    assert not vision.audit_point(
        "skip the ad", decision("tap_point", label="Skip", x=60, y=120), observation()
    )


@pytest.mark.parametrize(
    "ad,metadata,state,expected",
    [
        (True, "Song Title", "PLAYING(3)", False),
        (False, "Other Song", "PLAYING(3)", False),
        (False, "Song Title", "PAUSED(2)", False),
        (False, "Song Title", "PLAYING(3)", True),
    ],
)
def test_media_verification_requires_same_title_active_and_no_ad(
    monkeypatch, ad, metadata, state, expected
):
    monkeypatch.setattr(
        vision,
        "request_json",
        lambda *a: {
            "verified": True,
            "evidence": "النتيجة",
            "requires_playback": True,
            "media_title": "Song Title",
        },
    )
    obs = replace(
        observation(),
        ad_visible=ad,
        media=[{"state": state, "metadata": metadata, "package": "com.android.chrome"}],
    )
    assert vision.verify("play Song Title", obs)[0] is expected


def test_installed_social_profiles_are_not_guessed():
    apps = profiles.inventory(
        {"com.instagram.lite": "component", "com.android.chrome": "component"}
    )
    instagram = next(a for a in apps if a["name"] == "Instagram")
    youtube = next(a for a in apps if a["name"] == "YouTube")
    assert instagram["installed_packages"] == ["com.instagram.lite"]
    assert youtube["installed_packages"] == [] and youtube["tested"] is False


def test_missing_app_is_never_launched(monkeypatch):
    monkeypatch.setattr(adbctl, "_launcher_components", lambda *a: {})
    with pytest.raises(actions.Blocked):
        actions.perform(
            Path("adb"),
            "phone",
            decision("open_app", package="com.instagram.android"),
            observation(),
            ToolContext(RecordingPresenter()),
        )


def test_unfocused_and_control_character_typing_rejected():
    with pytest.raises(actions.Blocked):
        actions.validate(decision("type", text="hello"), observation())
    obs = observation()
    obs.controls["1"].update(editable=True, focused=True)
    with pytest.raises(actions.Blocked):
        actions.validate(decision("type", text="hello\n"), obs)


def test_tool_has_no_model_approval_action():
    result = android_task(
        {"action": "approve", "token": "anything"}, ToolContext(RecordingPresenter())
    )
    assert result.failed and "user-only" in result.text


def test_missing_key_and_bad_limits_do_not_start_workers(monkeypatch):
    manager = runner.TaskManager()
    monkeypatch.setattr(runner, "gemini_keys", lambda: [])
    with pytest.raises(actions.Blocked):
        start(manager)
    for value in [True, 0, 41, "20"]:
        with pytest.raises(ValueError):
            start(manager, value)
    assert not manager.jobs


def test_launcher_discovery_does_not_truncate_large_installed_list(monkeypatch):
    packages = "\n".join(f"com.example.app{i}/.Main" for i in range(400))
    monkeypatch.setattr(
        adbctl, "_run_adb", lambda *a, **k: subprocess.CompletedProcess([], 0, packages, "")
    )
    assert len(adbctl._launcher_components(Path("adb"), "phone")) == 400


def test_normalized_coordinates_convert_to_actual_image_pixels():
    obs = observation()
    d = actions.validate(
        decision("tap_point", x=500, y=840, label="Play", coordinate_space="normalized_1000"), obs
    )
    assert (d["x"], d["y"]) == (50, 168)
    assert d["coordinate_space"] == "image_pixels"


def test_approved_visual_tap_still_requires_independent_grounding(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(
        vision,
        "plan",
        lambda *a: decision("tap_point", x=50, y=100, label="Use without an account"),
    )
    audited = []

    def audit(*args, **kwargs):
        audited.append(kwargs)
        return False

    monkeypatch.setattr(vision, "audit_point", audit)
    job = start(manager, max_steps=1)
    wait_state(job, "waiting_confirmation")
    token = manager.status(job.id, trusted=True)["pending"]["token"]
    manager.approve(job.id, token)
    job.thread.join(3)
    assert audited == [{"approved": True}]
    assert calls == [] and job.state == "blocked"


def test_typing_does_not_follow_identical_field_into_different_conversation():
    obs = observation()
    assert not actions.still_grounded(
        obs, replace(obs, signature="another recipient"), decision("type", text="draft")
    )


def test_failed_thread_start_does_not_leave_a_stuck_job(rig, monkeypatch):
    manager, calls = rig

    def fail(thread):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(threading.Thread, "start", fail)
    with pytest.raises(actions.Blocked):
        start(manager)
    assert not manager.jobs and not calls


def test_skipping_an_ad_does_not_require_a_song_title(monkeypatch):
    monkeypatch.setattr(
        vision,
        "request_json",
        lambda *args: {
            "verified": True,
            "evidence": "اختفى الإعلان وعاد المشغل",
            "requires_playback": False,
            "media_title": "",
        },
    )
    assert vision.verify("تخط الإعلان في الفيديو الحالي", observation())[0] is True


def test_opaque_screen_visual_change_invalidates_approval_even_if_xml_is_identical():
    obs = observation()
    assert not actions.still_grounded(
        obs, replace(obs, image=b"different page same controls"), decision(), approved=True
    )


def test_unlabeled_icon_and_commit_resource_require_confirmation():
    assert actions.needs_confirmation(actions.validate(decision(), observation("123")))
    obs = observation("Continue")
    obs.controls["1"]["resource"] = "com.example:id/send_button"
    assert actions.needs_confirmation(actions.validate(decision(), obs))


def test_slow_capture_cannot_send_input_from_an_expired_snapshot(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(
        actions, "observe", lambda *args: replace(observation(), captured_at=time.monotonic() - 35)
    )
    monkeypatch.setattr(vision, "plan", lambda *args: decision())

    def perform(*args):
        adbctl._command_timeout(20)
        calls.append(args)

    monkeypatch.setattr(actions, "perform", perform)
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert job.state == "blocked" and not calls


def test_password_screen_stops_before_screenshot_upload(monkeypatch):
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(
        adbctl,
        "_run_adb",
        lambda *a, **k: subprocess.CompletedProcess(
            [], 0, "mCurrentFocus=Window{com.example.app/Main}", ""
        ),
    )
    monkeypatch.setattr(
        adbctl,
        "_read_ui_hierarchy",
        lambda *a: ET.fromstring(
            '<hierarchy><node password="true" bounds="[1,2][50,60]"/></hierarchy>'
        ),
    )
    calls = []
    monkeypatch.setattr(adbctl, "_run_adb_bytes", lambda *a, **k: calls.append(a))
    with pytest.raises(actions.Blocked):
        actions.observe(Path("adb"), "phone")
    assert calls == []


def test_confirmation_request_is_announced_through_voice_context(rig, monkeypatch):
    manager, calls = rig
    announced = threading.Event()
    messages = []

    def alert(message):
        messages.append(message)
        announced.set()

    monkeypatch.setattr(vision, "plan", lambda *args: decision(risk="commit"))
    state = manager.start("test", "", 1, ToolContext(RecordingPresenter(), system_message=alert))
    job = manager.jobs[state["id"]]
    assert announced.wait(2)
    assert job.state == "waiting_confirmation" and not calls
    assert "Phone" in messages[0] and "موافقتك" in messages[0]


@pytest.mark.parametrize("action", ["tap", "click_text", "key", "text", "swipe", "open_app",
                                    "open_url", "web_search", "play_media", "continue_media",
                                    "skip_ad", "shell", "TAP"])
def test_model_cannot_bypass_image_worker_even_with_forged_approval(monkeypatch, action):
    def no_adb(*args, **kwargs):
        pytest.fail("Public input must be rejected before touching ADB")

    monkeypatch.setattr(adbctl, "_find_adb", no_adb)
    result = adbctl.android_control(
        {"action": action, "x": 95, "y": 911, "target_text": "Share",
         "verified": True, "approved": True, "screenshot": "old.png"},
        ToolContext(RecordingPresenter()),
    )
    assert result.failed and "PHONE_INPUT_BLOCKED" in result.text
    assert "android_task" in result.text


def test_public_declaration_exposes_no_input_route():
    props = adbctl._SCHEMA["properties"]
    assert "click_text" not in props["action"]["enum"]
    assert not {"x", "y", "target_text", "url", "package", "text"} & props.keys()
    assert {"read_screen", "screenshot", "connect", "pair"} <= set(props["action"]["enum"])


@pytest.mark.parametrize("bad", ["empty", "old", "future", "invalid_size"])
def test_invalid_observation_blocks_before_any_planner_or_input(rig, monkeypatch, bad):
    manager, calls = rig
    obs = observation()
    if bad == "empty":
        obs = replace(obs, image=b"")
    elif bad == "old":
        obs = replace(obs, captured_at=time.monotonic() - 31)
    elif bad == "future":
        obs = replace(obs, captured_at=time.monotonic() + 100)
    else:
        obs = replace(obs, image_size=(0, 200))
    monkeypatch.setattr(actions, "observe", lambda *args: obs)
    monkeypatch.setattr(vision, "plan", lambda *args: pytest.fail("Invalid image reached planner"))
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert job.state == "blocked" and not calls
    assert job.view()["verified"] is False and job.view()["verification"] is None


def test_successful_last_tap_requires_new_after_image_and_verifier(rig, monkeypatch):
    manager, calls = rig
    seen = []

    def capture(*args):
        obs = observation(signature=str(len(seen)))
        seen.append(obs)
        return obs

    def verify(task, obs):
        assert calls, "Verification must happen after the action"
        assert obs is seen[-1] and obs is not seen[-2]
        return False, "قائمة المشاركة لم تظهر"

    monkeypatch.setattr(actions, "observe", capture)
    monkeypatch.setattr(vision, "plan", lambda *args: decision())
    monkeypatch.setattr(vision, "verify", verify)
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert len(calls) == 1 and len(seen) == 3
    assert job.state == "blocked" and job.view()["verified"] is False


def test_lost_screen_after_tap_cannot_be_reported_as_success(rig, monkeypatch):
    manager, calls = rig
    count = 0

    def capture(*args):
        nonlocal count
        count += 1
        if count == 3:
            raise actions.Blocked("لم تصل صورة ما بعد الضغط")
        return observation()

    monkeypatch.setattr(actions, "observe", capture)
    monkeypatch.setattr(vision, "plan", lambda *args: decision())
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert calls and job.state == "blocked"
    assert job.view()["verified"] is False


@pytest.mark.parametrize("evidence", ["", "   "])
def test_verifier_true_without_evidence_is_not_completion(rig, monkeypatch, evidence):
    manager, calls = rig
    monkeypatch.setattr(vision, "plan", lambda *args: decision("done"))
    monkeypatch.setattr(vision, "verify", lambda *args: (True, evidence))
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert job.state == "blocked" and not calls and not job.view()["verified"]


def test_delayed_verifier_cannot_certify_an_expired_image(rig, monkeypatch):
    manager, calls = rig
    monkeypatch.setattr(vision, "plan", lambda *args: decision("done"))

    def verify(task, obs):
        obs.captured_at -= 35
        return True, "claimed success after timeout"

    monkeypatch.setattr(vision, "verify", verify)
    job = start(manager, max_steps=1)
    job.thread.join(3)
    assert job.state == "blocked" and not calls and not job.view()["verified"]


def test_icon_only_share_uses_image_audit_then_verifies_menu(rig, monkeypatch):
    manager, calls = rig
    obs = replace(observation(), summary="OPAQUE SCREEN", controls={})
    monkeypatch.setattr(
        actions, "observe", lambda *args: replace(obs, captured_at=time.monotonic())
    )
    monkeypatch.setattr(vision, "plan", lambda *args: decision(
        "tap_point", label="Share", x=60, y=120, risk="commit",
    ))
    audited = []
    monkeypatch.setattr(vision, "audit_point", lambda *a, **k: audited.append(a[2]) or True)
    state = manager.start("افتح قائمة المشاركة فقط ولا ترسل شيئًا", "", 1,
                          ToolContext(RecordingPresenter()))
    job = manager.jobs[state["id"]]
    wait_state(job, "waiting_confirmation")
    assert not calls
    manager.approve(job.id, manager.status(job.id, trusted=True)["pending"]["token"])
    job.thread.join(4)
    assert len(audited) == 1 and len(calls) == 1
    assert job.view()["verified"] is True


def test_vision_payload_includes_both_current_image_and_controls(monkeypatch):
    from google import genai

    captured = []

    class Client:
        def __init__(self, **kwargs):
            self.models = self

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def generate_content(self, **kwargs):
            captured.append(kwargs)
            return type("Response", (), {"text": '{"action":"done"}'})()

    monkeypatch.setattr(vision, "gemini_keys", lambda: ["test-key"])
    monkeypatch.setattr(genai, "Client", Client)
    obs = observation()
    vision.plan("اضغط مشاركة", obs, {}, [])
    parts = captured[0]["contents"].parts
    assert '"controls"' in parts[0].text
    assert parts[1].inline_data.data == obs.image
    assert parts[1].inline_data.mime_type == "image/jpeg"
    # The coordinate guide never replaces clean evidence.
    assert parts[2].inline_data.data != obs.image


def test_point_audit_marks_exact_pixel_without_modifying_original(monkeypatch):
    obs = observation()
    original = obs.image
    sent = []
    monkeypatch.setattr(vision, "request_json", lambda rules, payload, marked: sent.append(marked)
                        or {"grounded": False, "navigation_only": True})
    assert not vision.audit_point("Share", {"x": 60, "y": 120, "label": "Share"}, obs)
    assert obs.image == original and sent[0].image != original
    with Image.open(io.BytesIO(sent[0].image)) as picture:
        red, green, blue = picture.getpixel((60, 120))
        assert red > green + 50 and red > blue + 50
    assert sent[0].captured_at == obs.captured_at
