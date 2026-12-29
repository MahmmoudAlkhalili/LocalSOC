"""Private ADB primitives with fake commands; public enforcement has separate tests."""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from typing import Any

import pytest

from muharraqi.adapters.presenter.console import RecordingPresenter
from muharraqi.tools.android_control import tool as android_module
from muharraqi.tools.android_control.tool import _android_control as android_control
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import ToolRegistry


def _context() -> ToolContext:
    return ToolContext(presenter=RecordingPresenter())


def _completed(
    arguments: Any, stdout: str = "", stderr: str = "", code: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=arguments,
        returncode=code,
        stdout=stdout,
        stderr=stderr,
    )


def _one_device(serial: str = "phone-1") -> str:
    return (
        "List of devices attached\n"
        f"{serial} device product:husky model:Pixel_8 device:husky transport_id:1\n"
    )


def test_missing_adb_explains_what_to_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: None)

    result = android_control({"action": "status"}, _context())

    assert result.failed
    assert "Platform-Tools" in result.text


def test_status_reports_ready_and_unauthorised_devices(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(
        android_module,
        "_run_adb",
        lambda adb, arguments, **kwargs: _completed(
            arguments,
            "List of devices attached\n"
            "ready-1 device model:Pixel_8 transport_id:1\n"
            "locked-2 unauthorized transport_id:2\n",
        ),
    )

    result = android_control({"action": "status"}, _context())

    assert not result.failed
    assert "ready-1 (Pixel 8): connected and ready" in result.text
    assert "locked-2: unauthorized" in result.text


def test_tap_targets_the_selected_device_without_a_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device("serial-7"))
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control({"action": "tap", "x": 120, "y": 450}, _context())

    assert not result.failed
    assert calls[-1] == [
        "-s",
        "serial-7",
        "shell",
        "input",
        "tap",
        "120",
        "450",
    ]


def test_multiple_devices_require_an_explicit_serial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(
        android_module,
        "_run_adb",
        lambda adb, arguments, **kwargs: _completed(
            arguments,
            "List of devices attached\na device\nb device\n",
        ),
    )

    result = android_control({"action": "key", "key": "home"}, _context())

    assert result.failed
    assert "More than one" in result.text
    assert "serial" in result.text


def test_unauthorised_phone_names_the_approval_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(
        android_module,
        "_run_adb",
        lambda adb, arguments, **kwargs: _completed(
            arguments,
            "List of devices attached\nphone-1 unauthorized\n",
        ),
    )

    result = android_control({"action": "key", "key": "back"}, _context())

    assert result.failed
    assert "Unlock the phone" in result.text
    assert "approve" in result.text


def test_network_address_rejects_command_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def must_not_run(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("an invalid address reached ADB")

    monkeypatch.setattr(android_module, "_run_adb", must_not_run)

    result = android_control(
        {"action": "connect", "address": "192.168.1.2:5555; erase"},
        _context(),
    )

    assert result.failed
    assert "safe ADB network address" in result.text


def test_connect_routes_to_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        return _completed(arguments, "connected to 192.168.1.2:5555")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "connect", "address": "192.168.1.2:5555"}, _context()
    )

    assert not result.failed
    assert calls == [["connect", "192.168.1.2:5555"]]


def test_modern_wireless_pairing_uses_address_and_six_digit_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        return _completed(arguments, "Successfully paired to 192.168.1.2:37123")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {
            "action": "pair",
            "address": "192.168.1.2:37123",
            "pairing_code": "123456",
        },
        _context(),
    )

    assert not result.failed
    assert calls == [["pair", "192.168.1.2:37123", "123456"]]


def test_pairing_rejects_a_bad_code_before_running_adb(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def must_not_run(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("an invalid pairing code reached ADB")

    monkeypatch.setattr(android_module, "_run_adb", must_not_run)

    result = android_control(
        {
            "action": "pair",
            "address": "192.168.1.2:37123",
            "pairing_code": "12 3456",
        },
        _context(),
    )

    assert result.failed
    assert "exactly 6 digits" in result.text


def test_usb_phone_can_be_switched_to_wireless_and_connected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(
                arguments,
                "List of devices attached\nphone-1 device usb:1-2 model:Pixel_8\n",
            )
        if arguments[-3:] == ["shell", "ip", "route"]:
            return _completed(
                arguments,
                "default via 192.168.1.1 dev wlan0 src 192.168.1.20 metric 303\n",
            )
        if "tcpip" in arguments:
            return _completed(arguments, "restarting in TCP mode port: 5555")
        return _completed(arguments, "connected to 192.168.1.20:5555")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control({"action": "enable_wireless"}, _context())

    assert not result.failed
    assert calls[-2] == ["-s", "phone-1", "tcpip", "5555"]
    assert calls[-1] == ["connect", "192.168.1.20:5555"]
    assert "USB cable can now be removed" in result.text


def test_wireless_discovery_reports_no_service_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(
        android_module,
        "_run_adb",
        lambda adb, arguments, **kwargs: _completed(
            arguments, "List of discovered mdns services\n"
        ),
    )

    result = android_control({"action": "wireless_services"}, _context())

    assert not result.failed
    assert "No Android wireless-debugging service" in result.text


def test_old_browser_package_resolves_the_real_default_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "resolve-activity" in arguments:
            return _completed(
                arguments,
                "com.android.chrome/com.google.android.apps.chrome.IntentDispatcher\n",
            )
        return _completed(arguments, "Starting: Intent")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "open_app", "package": "com.android.browser"}, _context()
    )

    assert not result.failed
    assert "com.android.chrome" in result.text
    assert calls[-1][-3:] == ["android.intent.action.VIEW", "-d", "https://www.google.com/"]


def test_open_app_resolves_a_real_launcher_activity_before_starting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "resolve-activity" in arguments:
            return _completed(
                arguments,
                "com.google.android.youtube/.app.honeycomb.Shell$HomeActivity\n",
            )
        return _completed(arguments, "Starting: Intent")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "open_app", "package": "com.google.android.youtube"}, _context()
    )

    assert not result.failed
    assert calls[-1][-5:] == [
        "android.intent.action.MAIN",
        "-c",
        "android.intent.category.LAUNCHER",
        "-p",
        "com.google.android.youtube",
    ]


def test_unknown_package_reports_real_launchable_packages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "resolve-activity" in arguments:
            return _completed(arguments, "No activity found\n")
        if "query-activities" in arguments:
            return _completed(
                arguments,
                "2 activities found:\n"
                "  com.android.chrome/com.google.android.apps.chrome.Main\n"
                "  com.android.settings/.Settings\n",
            )
        raise AssertionError(f"unexpected ADB call: {arguments}")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "open_app", "package": "com.example.not.real"}, _context()
    )

    assert result.failed
    assert "Real launchable packages include" in result.text
    assert "com.android.chrome" in result.text


def test_web_search_opens_the_encoded_query_in_the_phone_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "resolve-activity" in arguments:
            return _completed(
                arguments,
                "com.android.chrome/com.google.android.apps.chrome.IntentDispatcher\n",
            )
        return _completed(arguments, "Starting: Intent")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "web_search", "query": "يا ابن الأوادم"}, _context()
    )

    assert not result.failed
    assert calls[-1][-1] == (
        "https://www.google.com/search?q=%D9%8A%D8%A7+%D8%A7%D8%A8%D9%86+"
        "%D8%A7%D9%84%D8%A3%D9%88%D8%A7%D8%AF%D9%85"
    )


def test_click_text_reads_real_ui_and_prefers_result_over_search_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    hierarchy = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node class="android.webkit.WebView" text="يا ابن الأوادم - Google Search"
        clickable="false" bounds="[0,200][1080,2400]" />
  <node class="android.view.View" text="يا ابن الأوادم" clickable="true"
        bounds="[0,2400][1080,2400]" />
  <node class="android.widget.EditText" text="يا ابن الأوادم" clickable="true"
        bounds="[40,80][1040,180]" />
  <node class="android.view.View" text="" clickable="true"
        bounds="[20,300][1060,500]">
    <node class="android.view.View" text="عبدالمجيد عبدالله - يا ابن الأوادم"
          clickable="false" bounds="[60,330][980,430]" />
  </node>
</hierarchy>"""
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "uiautomator" in arguments:
            return _completed(arguments, "UI hierchary dumped")
        if "exec-out" in arguments and "cat" in arguments:
            return _completed(arguments, hierarchy)
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "click_text", "target_text": "يا ابن الأوادم"}, _context()
    )

    assert not result.failed
    assert "عبدالمجيد عبدالله" in result.text
    assert calls[-1][-4:] == ["input", "tap", "540", "400"]


@pytest.mark.parametrize(
    "node",
    [
        '<node class="android.widget.EditText" text="song" clickable="true" '
        'bounds="[0,80][1080,180]" />',
        '<node class="android.view.View" text="song" clickable="true" '
        'enabled="false" bounds="[0,80][1080,180]" />',
        '<node class="android.webkit.WebView" text="song" clickable="false" '
        'bounds="[0,80][1080,180]" />',
    ],
)
def test_click_text_does_not_tap_fields_disabled_controls_or_page_titles(
    node: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module, "_read_devices", lambda adb: [
        {"serial": "phone-1", "state": "device"}
    ])
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda adb, serial:
                        ET.fromstring(f"<hierarchy>{node}</hierarchy>"))

    def must_not_tap(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("A non-actionable match must never be tapped")

    monkeypatch.setattr(android_module, "_run_adb", must_not_tap)
    result = android_control({"action": "click_text", "target_text": "song"}, _context())
    assert result.failed
    assert "Could not find visible Android text" in result.text


def test_play_media_searches_taps_result_and_verifies_playback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    hierarchy = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node class="android.view.View" text="" clickable="true"
        bounds="[20,300][1060,500]">
    <node class="android.view.View" text="عبدالمجيد عبدالله - يا ابن الأوادم"
          clickable="false" bounds="[60,330][980,430]" />
  </node>
</hierarchy>"""
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "resolve-activity" in arguments:
            return _completed(
                arguments,
                "com.android.chrome/com.google.android.apps.chrome.IntentDispatcher\n",
            )
        if "uiautomator" in arguments:
            return _completed(arguments, "UI hierchary dumped")
        if "exec-out" in arguments and "cat" in arguments:
            return _completed(arguments, hierarchy)
        if "media_session" in arguments:
            return _completed(
                arguments,
                "package=com.android.chrome\n"
                "state=PlaybackState {state=3, position=1200}\n"
                "metadata: size=4, description=يا ابن الأوادم, عبدالمجيد عبدالله\n",
            )
        return _completed(arguments, "Starting: Intent")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control(
        {"action": "play_media", "query": "يا ابن الأوادم", "app": "browser"},
        _context(),
    )

    assert not result.failed
    assert "verified active media playback" in result.text
    opened_url = next(call[-1] for call in calls if "android.intent.action.VIEW" in call)
    assert "YouTube" in opened_url
    taps = [call[-4:] for call in calls if "tap" in call]
    assert taps == [["input", "tap", "540", "400"]]
    assert "cat" in calls[-1]  # The player is observed again after the tap.


@pytest.mark.parametrize("state", ["3", "PLAYING(3)"])
def test_playback_verification_matches_title_in_same_session(
    state: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def media_dump(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        return _completed(arguments,
            "package=com.android.chrome\n"
            f"state=PlaybackState {{state={state}, position=1200}}\n"
            "metadata: size=4, description=Advertisement\n"
            "package=com.google.android.youtube\n"
            "state=PlaybackState {state=PAUSED(2), position=1200}\n"
            "metadata: size=4, description=يا ابن الأوادم\n"
        )

    monkeypatch.setattr(android_module, "_run_adb", media_dump)
    assert android_module._playback_is_active(Path("adb"), "phone-1", "Advertisement")
    assert not android_module._playback_is_active(Path("adb"), "phone-1", "يا ابن الأوادم")


def test_screen_reading_reports_actual_app_controls_and_media(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module, "_read_devices", lambda adb: [
        {"serial": "phone-1", "state": "device"}
    ])
    root = ET.fromstring('''<hierarchy>
      <node text="Sign in" clickable="true" bounds="[0,100][200,200]" />
      <node text="private-password" class="android.widget.EditText" password="true"
            clickable="true" bounds="[0,200][200,300]" />
      <node text="offscreen song" clickable="true" bounds="[0,900][200,900]" />
    </hierarchy>''')
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: root)
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: [])
    monkeypatch.setattr(android_module, "_run_adb", lambda adb, arguments, **kwargs:
        _completed(arguments, "topResumedActivity=ActivityRecord{com.android.chrome/.Main}"))

    result = android_control({"action": "read_screen"}, _context())
    assert not result.failed
    assert "com.android.chrome/.Main" in result.text
    assert "clickable (100,150): Sign in" in result.text
    assert "[password hidden]" in result.text
    assert "private-password" not in result.text
    assert "offscreen song" not in result.text
    assert "playback is NOT verified" in result.text


@pytest.mark.parametrize("skip_label,ad_marker", [("Skip ad", ""), ("Skip", "Sponsored 2 of 2")])
def test_continue_media_uses_observed_skip_ad_then_verifies_song(
    skip_label: str, ad_marker: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    media = iter([
        [{"package": "com.android.chrome", "state": "PLAYING(3)", "metadata": "Advertisement"}],
        [{"package": "com.android.chrome", "state": "PLAYING(3)",
          "metadata": "عبدالمجيد عبدالله - يا أبن الاوادم"}],
    ])
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: next(media))
    root = ET.fromstring(f'''<hierarchy>
      <node text="Play music" clickable="true" bounds="[0,0][200,100]" />
      <node text="{ad_marker}" bounds="[0,300][200,400]" />
      <node text="{skip_label}" clickable="true" bounds="[400,600][600,700]" />
    </hierarchy>''')
    screens = iter([root, ET.fromstring('''<hierarchy><node text="YouTube Video Player"
        bounds="[0,0][600,700]" /></hierarchy>''')])
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: next(screens))
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    calls: list[list[str]] = []

    def run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(arguments)
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", run)
    result = android_module._continue_media(Path("adb"), "phone-1", "اغنية ابن الاوادم")
    assert not result.failed
    assert "verified active media playback" in result.text
    assert calls == [["-s", "phone-1", "shell", "input", "tap", "500", "650"]]


def test_continue_media_never_confirms_ad_or_taps_partial_play_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: [
        {"package": "com.android.chrome", "state": "PLAYING(3)", "metadata": "Advertisement"}
    ])
    snapshots: list[int] = []

    def read(*args: Any) -> Any:
        snapshots.append(1)
        return ET.fromstring('''<hierarchy>
          <node text="Play music" clickable="true" bounds="[0,0][200,100]" />
          <node text="Pause" clickable="true" bounds="[0,100][200,200]" />
          <node text="Skip" clickable="true" bounds="[0,200][200,300]" />
        </hierarchy>''')

    def no_taps(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("An advertisement is not the requested song")

    monkeypatch.setattr(android_module, "_read_ui_hierarchy", read)
    monkeypatch.setattr(android_module, "_run_adb", no_taps)
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    result = android_module._continue_media(Path("adb"), "phone-1", "requested song")
    assert result.failed
    assert "NOT verified" in result.text
    assert "continue_media" in result.text
    assert len(snapshots) == 5  # One snapshot per observation, not one per label.


def test_play_media_waits_for_real_result_and_strips_media_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    media = iter([[], [], [{"package": "com.android.chrome", "state": "PLAYING(3)",
                           "metadata": "عبدالمجيد عبدالله - يا أبن الاوادم"}]])
    roots = iter([
        ET.fromstring('''<hierarchy><node class="android.widget.EditText"
          text="ابن الاوادم" clickable="true" bounds="[0,0][200,100]" /></hierarchy>'''),
        ET.fromstring('''<hierarchy><node text="عبدالمجيد عبدالله - يا أبن الاوادم"
          clickable="true" bounds="[0,200][200,300]" /></hierarchy>'''),
        ET.fromstring('''<hierarchy><node text="YouTube Video Player"
          bounds="[0,0][600,700]" /></hierarchy>'''),
    ])
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: next(media))
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: next(roots))
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    urls: list[str] = []
    monkeypatch.setattr(android_module, "_open_web_url", lambda adb, serial, url: urls.append(url))
    calls: list[list[str]] = []

    def run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(arguments)
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", run)
    result = android_module._play_media(Path("adb"), "phone-1", "اغنية ابن الاوادم", "browser")
    assert not result.failed
    assert len(urls) == 1
    assert "%D8%A7%D8%BA%D9%86%D9%8A%D8%A9" not in urls[0]
    assert calls == [["-s", "phone-1", "shell", "input", "tap", "100", "250"]]


def test_skip_ad_waits_for_enabled_video_control_without_a_song_title(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module, "_read_devices", lambda adb: [
        {"serial": "phone-1", "state": "device"}
    ])
    screens = iter([
        ET.fromstring('''<hierarchy>
          <node text="Sponsored 1 of 2" bounds="[0,0][100,100]" />
          <node text="You can skip to video in 2" bounds="[0,100][200,200]" />
          <node text="Skip" enabled="false" clickable="true" bounds="[800,500][1000,600]" />
        </hierarchy>'''),
        ET.fromstring('''<hierarchy>
          <node text="Sponsored 1 of 2" bounds="[0,0][100,100]" />
          <node text="Skip" content-desc="Skip" enabled="true" clickable="true"
                bounds="[800,500][1000,600]" />
        </hierarchy>'''),
        ET.fromstring('''<hierarchy><node text="YouTube Video Player"
          bounds="[0,0][1080,800]" /></hierarchy>'''),
    ])
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: next(screens))
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: [])
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    taps: list[list[str]] = []

    def run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        taps.append(arguments)
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", run)
    result = android_control({"action": "skip_ad"}, _context())
    assert not result.failed
    assert "ad is no longer detected" in result.text
    assert "'Skip' at (900, 550)" in result.text
    assert taps == [["-s", "phone-1", "shell", "input", "tap", "900", "550"]]


def test_matching_media_metadata_does_not_hide_visible_ad(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    screens = iter([
        ET.fromstring('''<hierarchy><node text="Skip ads" content-desc="Skip ads button"
          clickable="true"
          bounds="[800,500][1000,600]" /></hierarchy>'''),
        ET.fromstring('''<hierarchy><node text="YouTube Video Player"
          bounds="[0,0][1080,800]" /></hierarchy>'''),
    ])
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: next(screens))
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: [
        {"package": "com.android.chrome", "state": "PLAYING(3)", "metadata": "requested song"}
    ])
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    taps: list[list[str]] = []

    def run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        taps.append(arguments)
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", run)
    result = android_module._continue_media(Path("adb"), "phone-1", "requested song")
    assert not result.failed
    assert "Ad controls pressed" in result.text
    assert len(taps) == 1


def test_skip_ad_does_not_claim_success_when_player_becomes_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    screens = iter([
        ET.fromstring('''<hierarchy><node text="Skip ad" clickable="true"
            bounds="[800,500][1000,600]" /></hierarchy>'''),
        *[ET.fromstring('''<hierarchy><node text="Web View"
            bounds="[0,0][1080,800]" /></hierarchy>''') for _ in range(7)],
    ])
    monkeypatch.setattr(android_module, "_read_ui_hierarchy", lambda *args: next(screens))
    monkeypatch.setattr(android_module, "_media_sessions", lambda *args: [])
    monkeypatch.setattr(android_module.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(android_module, "_run_adb", lambda adb, arguments, **kwargs:
                        _completed(arguments))
    result = android_module._skip_ad(Path("adb"), "phone-1")
    assert result.failed
    assert "Pressed 'Skip ad'" in result.text
    assert "ad dismissal is NOT verified" in result.text


def test_ad_detection_uses_full_video_hierarchy_not_truncated_summary() -> None:
    import xml.etree.ElementTree as ET

    nodes = ''.join(f'<node text="result {i}" bounds="[0,0][10,10]" />' for i in range(70))
    root = ET.fromstring('<hierarchy>' + nodes +
        '<node text="Sponsored 2 of 2" bounds="[0,0][10,10]" /></hierarchy>')
    assert "Sponsored" not in android_module._screen_summary(root)
    assert android_module._ad_visible(root)


def test_opaque_video_elements_require_screenshot_not_guessed_coordinates() -> None:
    import xml.etree.ElementTree as ET

    root = ET.fromstring('''<hierarchy><node class="android.widget.FrameLayout"
        content-desc="Web View" bounds="[0,0][1080,800]" /></hierarchy>''')
    summary = android_module._screen_summary(root)
    assert "OPAQUE WEBVIEW" in summary
    assert "screenshot and video_understand" in summary
    assert "do not guess a Skip coordinate" in summary


def test_busy_android_action_cannot_start_another_ui_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    class BusyLock:
        def acquire(self, **kwargs: Any) -> bool:
            return False

    def must_not_run(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("A concurrent Android request must not touch ADB")

    monkeypatch.setattr(android_module, "_CONTROL_LOCK", BusyLock())
    monkeypatch.setattr(android_module, "_find_adb", must_not_run)
    result = android_module.android_control({"action": "read_screen"}, _context())
    assert result.failed
    assert "Another Android action is still running" in result.text
    assert android_module._ACTION_DEADLINE.get() is None


def test_action_deadline_prevents_late_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(android_module.time, "monotonic", lambda: 100.0)
    token = android_module._ACTION_DEADLINE.set(103.0)
    try:
        assert android_module._command_timeout(20) == 3.0
        monkeypatch.setattr(android_module.time, "monotonic", lambda: 104.0)
        with pytest.raises(android_module.AdbControlError, match="time limit"):
            android_module._run_adb(Path("adb"), ["shell", "input", "tap", "1", "1"])
    finally:
        android_module._ACTION_DEADLINE.reset(token)


def test_arabic_text_uses_adb_keyboard_as_base64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        calls.append(list(arguments))
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        if "packages" in arguments:
            return _completed(arguments, "package:com.android.adbkeyboard\n")
        return _completed(arguments, "Broadcast completed: result=0")

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control({"action": "text", "text": "مرحبا أحمد"}, _context())

    assert not result.failed
    broadcast = calls[-1]
    assert "ADB_INPUT_B64" in broadcast
    assert "مرحبا أحمد" not in broadcast
    assert base64.b64encode("مرحبا أحمد".encode()).decode() in broadcast


def test_arabic_text_without_adb_keyboard_is_an_honest_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))

    def fake_run(adb: Path, arguments: list[str], **kwargs: Any) -> Any:
        if arguments == ["devices", "-l"]:
            return _completed(arguments, _one_device())
        return _completed(arguments)

    monkeypatch.setattr(android_module, "_run_adb", fake_run)

    result = android_control({"action": "text", "text": "مرحبا"}, _context())

    assert result.failed
    assert "ADB Keyboard" in result.text


def test_screenshot_saves_the_real_png(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    png = b"\x89PNG\r\n\x1a\nreal phone pixels"
    monkeypatch.setattr(android_module, "_find_adb", lambda: Path("adb"))
    monkeypatch.setattr(android_module, "_screenshot_dir", lambda: tmp_path)
    monkeypatch.setattr(
        android_module,
        "_run_adb",
        lambda adb, arguments, **kwargs: _completed(arguments, _one_device()),
    )
    monkeypatch.setattr(
        android_module,
        "_run_adb_bytes",
        lambda adb, arguments, **kwargs: subprocess.CompletedProcess(
            args=arguments,
            returncode=0,
            stdout=png,
            stderr=b"",
        ),
    )

    result = android_control({"action": "screenshot"}, _context())

    saved = list(tmp_path.glob("android-phone-1-*.png"))
    assert not result.failed
    assert len(saved) == 1
    assert saved[0].read_bytes() == png


def test_android_control_is_discovered() -> None:
    registry = ToolRegistry()

    assert registry.discover() == []
    assert "android_control" in registry
    assert registry.get("android_control").spec.declaration()["parameters"]["properties"]
