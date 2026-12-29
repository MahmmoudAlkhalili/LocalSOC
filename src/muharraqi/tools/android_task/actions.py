"""Ground observations in the phone, and execute only bounded actions."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from muharraqi.tools.android_control import tool as adbctl
from muharraqi.tools.context import ToolContext


class Blocked(RuntimeError):
    """A task needs user intervention, not another blind retry."""


MAX_SCREEN_AGE = 30.0


@dataclass
class Observation:
    foreground: str
    summary: str
    controls: dict[str, dict[str, Any]]
    signature: str
    image: bytes
    image_size: tuple[int, int]
    physical_size: tuple[int, int]
    media: list[dict[str, str]]
    ad_visible: bool
    captured_at: float

    def model_data(self) -> dict[str, Any]:
        return {
            "foreground": self.foreground,
            "screen": self.summary,
            "controls": self.controls,
            "image_size": self.image_size,
            "media": self.media,
            "ad_visible": self.ad_visible,
        }


def require_fresh(obs: Observation) -> None:
    """Fail closed on missing/stale image evidence, including delayed UI dumps."""
    if not obs.image or min(*obs.image_size, *obs.physical_size) <= 0:
        raise Blocked("لم تصل صورة شاشة صالحة؛ لن ننفذ خطوة أو نعلن نجاحًا.")
    if not 0 <= time.monotonic() - obs.captured_at <= MAX_SCREEN_AGE:
        raise Blocked("قراءة الشاشة قديمة؛ يلزم التقاط صورة وعناصر حديثة قبل التنفيذ أو التأكيد.")


def observe(adb: Path, serial: str) -> Observation:
    from PIL import Image

    # Age starts BEFORE reading the foreground/UI, not after a slow XML dump.
    captured_at = time.monotonic()
    result = adbctl._run_adb(adb, ["-s", serial, "shell", "dumpsys", "window", "windows"])
    adbctl._require_success(result, "read the foreground window")
    output = result.stdout
    focus = re.search(r"mCurrentFocus=.*", output)
    if focus is None:
        # Some Android releases omit focus from the filtered windows dump.
        result = adbctl._run_adb(adb, ["-s", serial, "shell", "dumpsys", "activity", "activities"])
        adbctl._require_success(result, "read the foreground activity")
        output = result.stdout
        focus = re.search(r"(?:mResumedActivity|topResumedActivity):?.*", output)
    foreground = focus.group(0) if focus else "unknown"
    if foreground == "unknown" or re.search(
        r"keyguard|com\.alrajhi|com\.alinma|com\.android\.permissioncontroller", foreground, re.I
    ):
        raise Blocked("تعذر تحديد الشاشة بأمان، أو أنها شاشة قفل/أذونات/خدمات مالية.")
    controls: dict[str, dict[str, Any]] = {}
    ad_visible = False
    try:
        root = adbctl._read_ui_hierarchy(adb, serial)
    except adbctl.AdbControlError:
        root = None
    if root is not None:
        if any(n.get("password") == "true" and adbctl._node_bounds(n) for n in root.iter()):
            raise Blocked("شاشة تسجيل دخول أو كلمة مرور؛ أكملها بنفسك ثم ابدأ مهمة جديدة.")
        for node in root.iter():
            bounds = adbctl._node_bounds(node)
            if not bounds or node.get("enabled") == "false":
                continue
            editable = node.get("class", "").endswith("EditText")
            if node.get("clickable") != "true" and not editable:
                continue
            label = adbctl._node_label(node)
            if not label:
                label = " | ".join(filter(None, (adbctl._node_label(n) for n in node.iter())))
            controls[str(len(controls) + 1)] = {
                "label": label[:400],
                "bounds": bounds,
                "editable": editable,
                "focused": node.get("focused") == "true",
                "resource": node.get("resource-id", ""),
            }
            if len(controls) == 160:
                break
        summary = adbctl._screen_summary(root)
        ad_visible = adbctl._ad_visible(root)
    else:
        summary = "OPAQUE SCREEN: UI hierarchy unavailable. Use the image; never guess."
    shot = adbctl._run_adb_bytes(adb, ["-s", serial, "exec-out", "screencap", "-p"])
    if shot.returncode or not shot.stdout:
        raise Blocked("لم تصل صورة شاشة الهاتف؛ لم يتم إرسال أي ضغطات.")
    with Image.open(io.BytesIO(shot.stdout)) as source:
        physical = source.size
        frame = source.convert("RGB")
    frame.thumbnail((1600, 1600))
    buffer = io.BytesIO()
    frame.save(buffer, format="JPEG", quality=80)
    try:
        media = adbctl._media_sessions(adb, serial)
    except adbctl.AdbControlError:
        media = []
    signature = hashlib.sha256(
        json.dumps([foreground, summary, controls], ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()
    observation = Observation(
        foreground,
        summary,
        controls,
        signature,
        buffer.getvalue(),
        frame.size,
        physical,
        media,
        ad_visible,
        captured_at,
    )
    require_fresh(observation)
    return observation


_ACTIONS = {
    "tap",
    "tap_point",
    "type",
    "swipe",
    "key",
    "open_app",
    "open_url",
    "wait",
    "done",
    "blocked",
}
_COMMIT = re.compile(
    r"\b(send|post|publish|share|reply|comment|like|follow|subscribe|delete|remove|buy|pay|"
    r"purchase|call|accept|allow|confirm|submit|repost|retweet|save|join|vote|report|block)\b"
    r"|إرسال|ارسال|أرسل|ارسل|نشر|شارك|مشاركة|تعليق|رد|إعجاب|اعجاب|متابعة|اشتراك|"
    r"حذف|شراء|دفع|اتصال|قبول|سماح|تأكيد|تاكيد|حفظ|انضمام|تصويت|إبلاغ",
    re.I,
)
_SAFE_POINT = re.compile(
    r"^(play|pause|skip ads?|skip|search|back|close|next video|تشغيل|إيقاف مؤقت|"
    r"تخطي الإعلان|تخطي الإعلانات|تخطي|بحث|رجوع|إغلاق)$",
    re.I,
)


def validate(decision: dict[str, Any], obs: Observation) -> dict[str, Any]:
    """Reject malformed/model-invented targets before they can reach ADB."""
    if decision.get("action") not in _ACTIONS:
        raise Blocked("خطة غير صالحة: نوع الخطوة غير معروف.")
    if decision.get("risk") not in {"navigation", "commit", "blocked"}:
        raise Blocked("لم يحدد المخطط أمان الخطوة.")
    d = dict(decision)
    action = d["action"]
    if action in {"tap", "type"}:
        control = obs.controls.get(str(d.get("control_id", "")))
        if control is None:
            raise Blocked("عنصر التحكم المطلوب غير موجود على الشاشة الحالية.")
        d["control_id"] = str(d["control_id"])
        d["label"] = control["label"]  # Never trust a model-supplied label for a node.
        d["resource"] = control.get("resource", "")
        if action == "type":
            if not control["editable"] or not control["focused"]:
                raise Blocked("حقل الكتابة غير محدد؛ يجب اختياره ومشاهدة الشاشة أولًا.")
            value = d.get("text")
            if not isinstance(value, str) or not 1 <= len(value) <= 1000:
                raise Blocked("نص الكتابة غير صالح.")
            if any(ord(c) < 32 for c in value):
                raise Blocked("إدخال النص لا يسمح بأسطر جديدة أو مفاتيح إرسال مخفية.")
    elif action == "tap_point":
        space = d.get("coordinate_space", "image_pixels")
        if space not in {"image_pixels", "normalized_1000"}:
            raise Blocked("نظام إحداثيات الصورة غير معروف.")
        for key, size in zip(("x", "y"), obs.image_size, strict=True):
            limit = 1000 if space == "normalized_1000" else size
            if type(d.get(key)) is not int or not 0 <= d[key] < limit:
                raise Blocked("إحداثيات الضغط خارج صورة الشاشة الحالية.")
            if space == "normalized_1000":
                d[key] = int(d[key] * size / 1000)
        d["coordinate_space"] = "image_pixels"
        if not isinstance(d.get("label"), str) or not d["label"].strip():
            raise Blocked("الضغط البصري يحتاج وصفًا للزر الظاهر.")
    elif action == "swipe" and d.get("direction") not in {"up", "down", "left", "right"}:
        raise Blocked("اتجاه تمرير غير صالح.")
    elif action == "key" and d.get("key") not in {"BACK", "HOME", "ENTER"}:
        raise Blocked("هذا المفتاح غير مسموح في المهمة.")
    elif action == "open_app":
        if not adbctl._PACKAGE_RE.fullmatch(str(d.get("package", ""))):
            raise Blocked("يجب اختيار حزمة حقيقية من قائمة التطبيقات.")
    elif action == "open_url":
        d["url"] = adbctl._safe_web_url(d.get("url"))
        parsed = urlsplit(d["url"])
        if parsed.scheme != "https" or parsed.username or parsed.password:
            raise Blocked("الروابط يجب أن تكون HTTPS بلا بيانات دخول.")
    return d


def needs_confirmation(d: dict[str, Any]) -> bool:
    if d["action"] in {"wait", "done", "blocked"}:
        return False
    if d["risk"] != "navigation":
        return True
    if d["action"] == "key":
        return d["key"] == "ENTER"
    if d["action"] == "open_url":
        # Only bare home pages and explicit read/search/media links are automatic.
        parsed = urlsplit(d["url"])
        return bool(_COMMIT.search(d["url"])) or not (
            parsed.path in {"", "/", "/search", "/results", "/watch"}
            and not re.search(r"token|auth|confirm|invite|action", parsed.query, re.I)
        )
    label = str(d.get("label", ""))
    if d["action"] == "tap_point":
        return not bool(_SAFE_POINT.fullmatch(label.strip()))
    if d["action"] == "tap":
        resource = str(d.get("resource", "")).replace("_", " ")
        return not re.search(r"[A-Za-z\u0600-\u06ff]", label) or bool(
            _COMMIT.search(label + " " + resource)
        )
    return False


def still_grounded(
    old: Observation, fresh: Observation, d: dict[str, Any], *, approved: bool = False
) -> bool:
    if fresh.foreground != old.foreground or fresh.physical_size != old.physical_size:
        return False
    if (approved or d["action"] == "type") and fresh.signature != old.signature:
        return False
    # Opaque WebViews can expose identical XML while the recipient/page changes.
    # A one-use approval must not carry over to a visually different screen.
    if approved and fresh.image != old.image:
        return False
    if d["action"] in {"tap", "type"}:
        return old.controls[d["control_id"]] == fresh.controls.get(d["control_id"])
    if d["action"] == "tap_point":
        from PIL import Image, ImageChops, ImageStat

        if fresh.image_size != old.image_size:
            return False
        # Compare the actual button region, not a video that changes every frame.
        x, y = d["x"], d["y"]
        box = (
            max(0, x - 45),
            max(0, y - 25),
            min(x + 46, old.image_size[0]),
            min(y + 26, old.image_size[1]),
        )
        a = Image.open(io.BytesIO(old.image)).convert("RGB").crop(box)
        b = Image.open(io.BytesIO(fresh.image)).convert("RGB").crop(box)
        return max(ImageStat.Stat(ImageChops.difference(a, b)).mean) < 5
    return True


def perform(
    adb: Path, serial: str, d: dict[str, Any], obs: Observation, context: ToolContext
) -> None:
    """Caller holds the shared phone lock and checks stop before every command."""
    require_fresh(obs)
    action = d["action"]
    args: dict[str, Any] = {"action": action, "serial": serial}
    if action in {"tap", "tap_point"}:
        if action == "tap":
            left, top, right, bottom = obs.controls[d["control_id"]]["bounds"]
            x, y = (left + right) // 2, (top + bottom) // 2
        else:
            x = int(d["x"] * obs.physical_size[0] / obs.image_size[0])
            y = int(d["y"] * obs.physical_size[1] / obs.image_size[1])
        if not 0 <= x < obs.physical_size[0] or not 0 <= y < obs.physical_size[1]:
            raise Blocked("عنصر التحكم خارج الشاشة.")
        args.update(action="tap", x=x, y=y)
    elif action == "type":
        args.update(action="text", text=d["text"])
    elif action == "swipe":
        w, h = obs.physical_size
        points = {
            "up": (0.5, 0.72, 0.5, 0.3),
            "down": (0.5, 0.3, 0.5, 0.72),
            "left": (0.8, 0.5, 0.2, 0.5),
            "right": (0.2, 0.5, 0.8, 0.5),
        }
        x1, y1, x2, y2 = points[d["direction"]]
        args.update(x1=int(w * x1), y1=int(h * y1), x2=int(w * x2), y2=int(h * y2), duration_ms=350)
    elif action == "key":
        args["key"] = d["key"]
    elif action == "open_app":
        if d["package"] not in adbctl._launcher_components(adb, serial):
            raise Blocked("التطبيق المطلوب غير مثبت أو غير قابل للتشغيل على هذا الهاتف.")
        args["package"] = d["package"]
    elif action == "open_url":
        # Android's remote shell parses arguments even though the local shell is disabled.
        url = d["url"]
        handler = adbctl._default_view_handler(adb, serial, shlex.quote(url))
        result = adbctl._run_adb(
            adb,
            [
                "-s",
                serial,
                "shell",
                "am",
                "start",
                "-n",
                handler,
                "-a",
                "android.intent.action.VIEW",
                "-d",
                shlex.quote(url),
            ],
        )
        adbctl._activity_succeeded(result, "open the web page on Android")
        return
    else:
        raise Blocked("لا يوجد إجراء هاتف قابل للتنفيذ.")
    outcome = adbctl._android_control(args, context)
    if outcome.failed:
        raise Blocked(outcome.text)
