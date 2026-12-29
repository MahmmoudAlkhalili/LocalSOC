"""Backend-authored phone announcements, shared by the worker and voice guard."""

from collections.abc import Mapping
from typing import Any


def phone_announcement(status: Mapping[str, Any]) -> str:
    proof = status.get("verification")
    verified = (status.get("state") == "completed" and status.get("verified") is True
                and isinstance(proof, dict) and bool(proof.get("evidence")))
    if verified:
        return "تم تنفيذ طلب الهاتف، وتأكدت من النتيجة على الشاشة."
    return {
        "running": "جار تنفيذ طلب الهاتف. لم تتأكد النتيجة بعد.",
        "waiting_confirmation": "الخطوة تحتاج موافقتك من صفحة Phone، ولم تنفذ بعد.",
        "stopping": "جار إيقاف مهمة الهاتف.",
        "stopped": "توقفت مهمة الهاتف. لم تتأكد النتيجة المطلوبة.",
        "idle": "لا توجد مهمة هاتف نشطة.",
    }.get(str(status.get("state")), "تعذر إكمال طلب الهاتف. النتيجة غير مؤكدة.")
