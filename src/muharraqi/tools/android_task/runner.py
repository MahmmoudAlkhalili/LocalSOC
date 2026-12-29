"""One phone job at a time, with cancellation and one-use UI confirmations."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from muharraqi.config.keys import gemini_keys
from muharraqi.config.paths import resolve_paths
from muharraqi.core.phone import phone_announcement
from muharraqi.tools.android_control import tool as adbctl
from muharraqi.tools.android_task import actions, profiles, vision
from muharraqi.tools.android_task.actions import Blocked
from muharraqi.tools.context import ToolContext

_ACTIVE = {"running", "waiting_confirmation", "stopping"}


@dataclass
class Job:
    task: str
    serial: str
    max_steps: int
    context: ToolContext
    id: str = field(default_factory=lambda: secrets.token_hex(8))
    state: str = "running"
    message: str = "جارٍ الاتصال بالهاتف وقراءة الشاشة."
    steps: int = 0
    deadline: float = field(default_factory=lambda: time.monotonic() + 480)
    history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=40))
    stop: threading.Event = field(default_factory=threading.Event)
    wake: threading.Event = field(default_factory=threading.Event)
    lock: Any = field(default_factory=threading.RLock)
    thread: threading.Thread | None = None
    pending: dict[str, Any] | None = None
    approved: str | None = None
    image: bytes = b""
    image_version: int = 0
    foreground: str = ""
    apps: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] | None = None

    def view(self, *, trusted: bool = False) -> dict[str, Any]:
        with self.lock:
            verified = self.state == "completed" and bool(self.verification)
            announcement = phone_announcement({
                "state": self.state, "verified": verified, "verification": self.verification,
            })
            pending = None
            if self.pending:
                pending = {k: v for k, v in self.pending.items() if trusted or k != "token"}
            return {
                "id": self.id,
                "task": self.task,
                "serial": self.serial,
                "state": self.state,
                "message": self.message,
                "steps": self.steps,
                "max_steps": self.max_steps,
                "foreground": self.foreground,
                "history": list(self.history),
                "pending": pending,
                "image_version": self.image_version,
                "apps": self.apps,
                "verified": verified,
                "verification": self.verification if verified else None,
                "announcement": announcement,
            }


class TaskManager:
    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}
        self.lock = threading.RLock()

    def start(self, task: str, serial: str, max_steps: int, context: ToolContext) -> dict[str, Any]:
        if not isinstance(task, str) or not 1 <= len(task.strip()) <= 2000:
            raise ValueError("اكتب مهمة واضحة، حتى 2000 حرف.")
        if type(max_steps) is not int or not 1 <= max_steps <= 40:
            raise ValueError("عدد الخطوات يجب أن يكون بين 1 و40.")
        if not isinstance(serial, str) or len(serial) > 200:
            raise ValueError("عنوان الهاتف غير صالح.")
        if not gemini_keys():
            raise Blocked("مفتاح خدمة الرؤية غير موجود؛ لم تبدأ المهمة.")
        adb = adbctl._find_adb()
        if adb is None:
            raise Blocked("ADB غير موجود؛ لن يتم تنزيل أي شيء تلقائيًا.")
        with self.lock:
            if any(
                j.state in _ACTIVE or (j.thread and j.thread.is_alive()) for j in self.jobs.values()
            ):
                raise Blocked("هناك مهمة هاتف نشطة؛ أوقفها أو انتظر انتهاءها أولًا.")
            job = Job(task.strip(), serial.strip(), max_steps, context)
            self.jobs[job.id] = job
            while len(self.jobs) > 20:
                del self.jobs[next(iter(self.jobs))]
            job.thread = threading.Thread(
                target=self._run, args=(job, adb), daemon=True, name=f"phone-{job.id}"
            )
            try:
                job.thread.start()
            except RuntimeError:
                del self.jobs[job.id]
                raise Blocked("تعذر بدء مهمة الهاتف؛ لا توجد مهمة نشطة.") from None
            return job.view()

    def status(self, job_id: str = "", *, trusted: bool = False) -> dict[str, Any]:
        with self.lock:
            if not self.jobs:
                return {"state": "idle", "message": "لا توجد مهمة هاتف نشطة."}
            job = self.jobs.get(job_id) if job_id else next(reversed(self.jobs.values()))
            if job is None:
                raise ValueError("مهمة الهاتف غير موجودة.")
            return job.view(trusted=trusted)

    def stop_job(self, job_id: str = "") -> dict[str, Any]:
        with self.lock:
            state = self.status(job_id)
            if "id" not in state:
                return state
            job = self.jobs[state["id"]]
            with job.lock:
                if job.state in _ACTIVE:
                    job.stop.set()
                    job.wake.set()
                    job.pending = None
                    job.approved = None
                    job.state = "stopping"
                    job.message = "جارٍ الإيقاف؛ لن تُرسل خطوة جديدة."
            return job.view()

    def stop_all(self) -> None:
        with self.lock:
            for job in self.jobs.values():
                self.stop_job(job.id)

    def approve(self, job_id: str, token: str) -> dict[str, Any]:
        """Only the authenticated phone-board endpoint exposes this method."""
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                raise ValueError("مهمة الهاتف غير موجودة.")
            with job.lock:
                if (
                    job.state != "waiting_confirmation"
                    or not job.pending
                    or not token
                    or job.approved is not None
                    or job.stop.is_set()
                    or time.monotonic() >= job.deadline
                    or not secrets.compare_digest(token, job.pending["token"])
                ):
                    raise ValueError("الموافقة غير صالحة أو انتهت صلاحيتها؛ اقرأ الحالة الحالية.")
                job.approved = token
                job.wake.set()
                return job.view(trusted=True)

    def screen(self, job_id: str) -> bytes | None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job:
                with job.lock:
                    return job.image or None
            return None

    def _record(self, job: Job, event: str, detail: str) -> None:
        with job.lock:
            job.history.append({"step": job.steps, "event": event, "detail": detail[:800]})
            job.message = detail[:800]
        job.context.log(f"Phone {job.id}: {event}: {detail[:250]}")

    @staticmethod
    def _checkpoint(job: Job) -> None:
        if job.stop.is_set():
            raise Blocked("توقفت المهمة بطلبك.")
        if time.monotonic() >= job.deadline:
            raise Blocked("انتهى الحد الزمني للمهمة دون نتيجة مؤكدة.")

    def _observe(self, job: Job, adb: Path) -> actions.Observation:
        self._checkpoint(job)
        with job.lock:
            job.message = "جارٍ قراءة شاشة الهاتف والتحقق من التطبيق الظاهر."
        obs = actions.observe(adb, job.serial)
        actions.require_fresh(obs)
        self._checkpoint(job)
        with job.lock:
            job.image, job.foreground = obs.image, obs.foreground
            job.image_version += 1
        return obs

    def _verify(self, job: Job, obs: actions.Observation) -> bool:
        """Only this gate may mark a job completed, never a tap or planner claim."""
        actions.require_fresh(obs)
        verified, evidence = vision.verify(job.task, obs)
        self._checkpoint(job)
        actions.require_fresh(obs)  # A slow verifier must not certify an old frame.
        evidence = str(evidence).strip()[:800]
        self._record(job, "verification", evidence or "لم يصل دليل تحقق من الشاشة.")
        if verified is not True or not evidence:
            return False
        with job.lock:
            self._checkpoint(job)
            job.verification = {
                "evidence": evidence,
                "image_version": job.image_version,
                "foreground": obs.foreground,
                "screen_signature": obs.signature,
            }
            job.state = "completed"
        return True

    def _confirmation(self, job: Job, decision: dict[str, Any]) -> None:
        token = secrets.token_urlsafe(24)
        with job.lock:
            self._checkpoint(job)
            job.wake.clear()
            job.pending = {
                "token": token,
                "action": decision,
                "notice": "راجع الشاشة والمستلم والمحتوى قبل السماح بهذه الخطوة فقط.",
            }
            job.approved = None
            job.state = "waiting_confirmation"
        self._record(job, "confirmation", "الخطوة تحتاج موافقتك من صفحة Phone؛ لم تنفذ بعد.")
        job.context.report_phone(job.view())
        while not job.wake.wait(1):
            self._checkpoint(job)
        self._checkpoint(job)
        with job.lock:
            if job.approved != token:
                raise Blocked("الموافقة غير مكتملة.")
            job.pending, job.approved = None, None
            job.state = "running"

    def _run(self, job: Job, adb: Path) -> None:
        acquired = adbctl._CONTROL_LOCK.acquire(blocking=False)
        cancel_token = adbctl._ACTION_CANCELLED.set(job.stop.is_set)
        deadline_token = adbctl._ACTION_DEADLINE.set(job.deadline)
        try:
            if not acquired:
                raise Blocked("الهاتف مشغول بخطوة أخرى؛ انتظر انتهاءها ثم أعد المحاولة.")
            self._checkpoint(job)
            job.serial = adbctl._select_device(adb, job.serial)
            launchers = adbctl._launcher_components(adb, job.serial)
            job.apps = {"launchers": launchers, "social": profiles.inventory(launchers)}
            unchanged, previous = 0, ""
            for step in range(1, job.max_steps + 1):
                self._checkpoint(job)
                with job.lock:
                    job.steps = step
                obs = self._observe(job, adb)
                unchanged = unchanged + 1 if obs.signature == previous else 0
                previous = obs.signature
                if unchanged >= 5:
                    raise Blocked("الشاشة لم تتغير بعد عدة محاولات؛ أوقفت التكرار.")
                with job.lock:
                    job.message = "جارٍ تحليل الشاشة واختيار الخطوة التالية."
                d = actions.validate(vision.plan(job.task, obs, job.apps, list(job.history)), obs)
                self._checkpoint(job)  # A stop during the model request must prevent late input.
                action = d["action"]
                reason = str(d.get("reason", ""))[:600]
                if action == "blocked" or d["risk"] == "blocked":
                    raise Blocked(reason or "المهمة تحتاج تدخل المستخدم.")
                if action == "done":
                    # Fresh image and an independent verifier; the planner's claim is ignored.
                    fresh = self._observe(job, adb)
                    if self._verify(job, fresh):
                        break
                    continue
                if action == "wait":
                    self._record(job, "wait", reason)
                    job.stop.wait(2)
                    continue
                approved = actions.needs_confirmation(d)
                if approved:
                    self._confirmation(job, d)
                fresh = self._observe(job, adb)
                if not actions.still_grounded(obs, fresh, d, approved=approved):
                    self._record(job, "stale", "تغيرت الشاشة؛ أُلغيت الخطوة والموافقة القديمة.")
                    continue
                if action == "tap_point":
                    if not vision.audit_point(job.task, d, fresh, approved=approved):
                        self._record(
                            job,
                            "ungrounded",
                            f"رفض موضع {d.get('label')!r} عند pixel ({d['x']}, {d['y']}) "
                            f"في صورة {fresh.image_size}: العلامة ليست على الزر المؤكد. "
                            "لم يتم الضغط؛ أعد تحديد مركز الزر الفعلي، لا تكرر الموضع المرفوض.",
                        )
                        continue
                    # Do not apply coordinates to a page that changed during the audit.
                    newest = self._observe(job, adb)
                    if not actions.still_grounded(fresh, newest, d, approved=approved):
                        self._record(
                            job, "stale", "تغير الزر البصري أثناء التحقق؛ أعيد قراءة الشاشة."
                        )
                        continue
                    fresh = newest
                self._checkpoint(job)
                actions.require_fresh(fresh)
                # Device queries performed inside an action must not turn a
                # fresh screen into old coordinates by the time input is sent.
                input_deadline = adbctl._ACTION_DEADLINE.set(
                    min(job.deadline, fresh.captured_at + actions.MAX_SCREEN_AGE)
                )
                try:
                    actions.perform(adb, job.serial, d, fresh, job.context)
                finally:
                    adbctl._ACTION_DEADLINE.reset(input_deadline)
                self._record(job, "action", f"{action}: {reason}. ننتظر التحقق من النتيجة.")
                job.stop.wait(1)
                # Even the last allowed input gets an AFTER image and independent
                # outcome check. Never end on the ADB 'tap succeeded' response.
                after = self._observe(job, adb)
                if self._verify(job, after):
                    break
            else:
                raise Blocked("انتهى عدد الخطوات؛ لا توجد نتيجة مؤكدة بعد.")
        except (Blocked, adbctl.AdbControlError) as exc:
            job.state = "stopped" if job.stop.is_set() else "blocked"
            self._record(job, job.state, str(exc))
        except Exception as exc:  # noqa: BLE001 - isolate worker failures, never leak SDK payloads
            job.state = "stopped" if job.stop.is_set() else "failed"
            self._record(job, job.state, f"تعذر إكمال المهمة ({type(exc).__name__}).")
        finally:
            with job.lock:
                if job.stop.is_set():
                    job.state = "stopped"
                    job.message = "توقفت المهمة؛ لن تُرسل خطوات جديدة."
                job.pending, job.approved = None, None
            adbctl._ACTION_CANCELLED.reset(cancel_token)
            adbctl._ACTION_DEADLINE.reset(deadline_token)
            if acquired:
                adbctl._CONTROL_LOCK.release()
            self._save_report(job)
            job.context.report_phone(job.view())

    @staticmethod
    def _save_report(job: Job) -> None:
        # Screenshots remain in RAM, not an ever-growing collection on disk.
        try:
            directory = resolve_paths().state_dir / "android_tasks"
            directory.mkdir(parents=True, exist_ok=True)
            report = job.view()
            report.pop("pending", None)
            temporary = directory / f"{job.id}.tmp"
            temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            temporary.replace(directory / f"{job.id}.json")
        except OSError:
            job.context.log("تعذر حفظ تقرير الهاتف؛ حالة المهمة ما زالت ظاهرة في لوحة التحكم.")


manager = TaskManager()
