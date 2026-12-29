"""Discovery hints, never proof that an application is installed."""

from __future__ import annotations

from typing import Any

PROFILES = {
    "YouTube": (("com.google.android.youtube",), "https://m.youtube.com/"),
    "Instagram": (("com.instagram.android", "com.instagram.lite"), "https://www.instagram.com/"),
    "Facebook": (("com.facebook.katana", "com.facebook.lite"), "https://m.facebook.com/"),
    "TikTok": (("com.zhiliaoapp.musically", "com.ss.android.ugc.trill"), "https://www.tiktok.com/"),
    "X": (("com.twitter.android",), "https://x.com/"),
    "WhatsApp": (("com.whatsapp", "com.whatsapp.w4b"), "https://web.whatsapp.com/"),
    "Telegram": (
        ("org.telegram.messenger", "org.telegram.messenger.web"),
        "https://web.telegram.org/",
    ),
    "Snapchat": (("com.snapchat.android",), "https://www.snapchat.com/"),
    "Messenger": (("com.facebook.orca", "com.facebook.mlite"), "https://www.messenger.com/"),
    "Threads": (("com.instagram.barcelona",), "https://www.threads.com/"),
    "LinkedIn": (("com.linkedin.android",), "https://www.linkedin.com/"),
    "Reddit": (("com.reddit.frontpage",), "https://www.reddit.com/"),
    "Pinterest": (("com.pinterest",), "https://www.pinterest.com/"),
    "Discord": (("com.discord",), "https://discord.com/app"),
}


def inventory(launchers: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "installed_packages": [p for p in packages if p in launchers],
            "web_fallback": url,
            "tested": False,
        }
        for name, (packages, url) in PROFILES.items()
    ]
