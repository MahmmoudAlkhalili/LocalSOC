"""Drive a real browser: open pages, read them, click, type.

The assistant gets its own visible Chromium window (Playwright, the
``browser`` extra) with a persistent profile under the data directory - so
logins survive between sessions, and the user watches every move it makes.
It deliberately does NOT hijack the user's own Chrome profile: Chrome locks
it while running, and the assistant acting inside the user's live session is
exactly the kind of surprise this rebuild avoids.

Threading is the one hard constraint here: Playwright's sync API must stay on
the thread that created it, while the dispatcher runs each tool call on
whatever pool thread is free. So a single dedicated worker thread OWNS the
browser and everything else talks to it through a command queue. The browser
stays open between tool calls - that is the point: 'open ebay', then 'click
laptops', then 'read it' compose into one session.
"""

from __future__ import annotations

import queue
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_COMMAND_TIMEOUT_S = 40.0
_PAGE_TEXT_CAP = 3_500
_CLICK_TIMEOUT_MS = 6_000

_INSTALL_HINT = (
    "The browser backend is not installed. Run: pip install -e .[browser] "
    "and then: playwright install chromium"
)


def _normalize_url(url: str) -> str:
    """'ebay' -> https://ebay.com, 'ebay.com' -> https://ebay.com."""
    url = url.strip()
    if not url:
        return "about:blank"
    if "://" in url:
        return url
    if "." not in url:
        url += ".com"
    return "https://" + url


def _tidy(text: str) -> str:
    """Page text for a spoken reply: collapsed whitespace, capped length."""
    collapsed = re.sub(r"[ \t]+", " ", text)
    collapsed = re.sub(r"\n{2,}", "\n", collapsed).strip()
    if len(collapsed) > _PAGE_TEXT_CAP:
        collapsed = collapsed[:_PAGE_TEXT_CAP] + " ... (the page continues)"
    return collapsed


@dataclass
class _Command:
    action: str
    args: dict[str, str]
    reply: queue.Queue[tuple[bool, str]] = field(default_factory=lambda: queue.Queue(1))


class _Worker:
    """The one thread that owns Playwright and the browser it launched."""

    def __init__(self) -> None:
        self.commands: queue.Queue[_Command] = queue.Queue()
        self.thread = threading.Thread(
            target=self._run, name="muharraqi-browser", daemon=True
        )
        self._playwright: Any = None
        self._context: Any = None
        self._page: Any = None
        self.thread.start()

    # ── thread body ──────────────────────────────────────────────────────────

    def _run(self) -> None:
        while True:
            command = self.commands.get()
            if command.action == "quit":
                command.reply.put((True, self._teardown()))
                return
            try:
                outcome = self._handle(command.action, command.args)
            except ImportError:
                outcome = (False, _INSTALL_HINT)
            except Exception as exc:  # noqa: BLE001 - the worker must survive anything
                # A manually-closed window presents as 'target closed': reset
                # so the next 'open' relaunches instead of failing forever.
                if "closed" in str(exc).lower():
                    self._teardown()
                    outcome = (False, "The browser window was closed. Say 'open ...' again.")
                else:
                    outcome = (False, f"Browser action failed: {exc}")
            command.reply.put(outcome)

    def _launch(self) -> None:
        from playwright.sync_api import sync_playwright

        profile = resolve_paths().state_dir / "browser_profile"
        profile.mkdir(parents=True, exist_ok=True)
        self._playwright = sync_playwright().start()
        self._context = self._playwright.chromium.launch_persistent_context(
            user_data_dir=str(profile),
            headless=False,
            viewport=None,
            args=["--start-maximized"],
        )
        pages = self._context.pages
        self._page = pages[0] if pages else self._context.new_page()

    def _teardown(self) -> str:
        for closer in (self._context, self._playwright):
            if closer is not None:
                try:
                    close = getattr(closer, "close", None) or getattr(closer, "stop", None)
                    if close:
                        close()
                except Exception:  # noqa: BLE001 - teardown must not fail teardown
                    pass
        self._playwright = self._context = self._page = None
        return "Browser closed."

    # ── actions, all on the owner thread ─────────────────────────────────────

    def _handle(self, action: str, args: dict[str, str]) -> tuple[bool, str]:
        if action == "open":
            if self._page is None:
                self._launch()
            url = _normalize_url(args.get("target", ""))
            self._page.goto(url, wait_until="domcontentloaded", timeout=30_000)
            return True, f"Opened {url}. The page is titled: {self._page.title()!r}."

        if action == "status":
            if self._page is None:
                return True, "The browser is not open."
            return True, f"On {self._page.url!r}, titled {self._page.title()!r}."

        if action == "close":
            return True, self._teardown()

        if self._page is None:
            return False, "The browser is not open yet. Start with action='open'."

        if action == "read":
            body = self._page.inner_text("body", timeout=10_000)
            return True, f"{self._page.title()}: {_tidy(body)}"

        if action == "click":
            target = args.get("target", "")
            if not target:
                return False, "What should I click? Give me its visible text."
            for locator in (
                self._page.get_by_role("link", name=target),
                self._page.get_by_role("button", name=target),
                self._page.get_by_text(target),
            ):
                try:
                    locator.first.click(timeout=_CLICK_TIMEOUT_MS)
                    self._page.wait_for_load_state("domcontentloaded", timeout=10_000)
                    return True, (
                        f"Clicked {target!r}. Now on: {self._page.title()!r}."
                    )
                except Exception:  # noqa: BLE001 - try the next way of finding it
                    continue
            return False, f"I could not find anything to click matching {target!r}."

        if action == "type":
            text = args.get("text", "")
            if not text:
                return False, "What should I type?"
            fieldname = args.get("target", "")
            candidates = (
                [
                    self._page.get_by_placeholder(fieldname),
                    self._page.get_by_label(fieldname),
                    self._page.get_by_role("textbox", name=fieldname),
                ]
                if fieldname
                else []
            ) + [
                self._page.get_by_role("searchbox"),
                self._page.get_by_role("textbox"),
                self._page.locator("input:visible, textarea:visible"),
            ]
            for locator in candidates:
                try:
                    locator.first.fill(text, timeout=_CLICK_TIMEOUT_MS)
                    if args.get("submit") == "yes":
                        locator.first.press("Enter")
                        self._page.wait_for_load_state("domcontentloaded", timeout=10_000)
                        return True, f"Typed {text!r} and submitted."
                    return True, f"Typed {text!r} into the field."
                except Exception:  # noqa: BLE001 - try the next candidate field
                    continue
            return False, "I could not find a text field to type into on this page."

        if action == "press":
            key = args.get("target", "") or "Enter"
            self._page.keyboard.press(key)
            return True, f"Pressed {key}."

        if action == "back":
            self._page.go_back(wait_until="domcontentloaded", timeout=15_000)
            return True, f"Went back. Now on: {self._page.title()!r}."

        return False, (
            f"Unknown browser action {action!r}. Use open, read, click, type, "
            "press, back, status, or close."
        )


_worker: _Worker | None = None
_worker_lock = threading.Lock()


def _submit(action: str, args: dict[str, str]) -> tuple[bool, str]:
    """Send one command to the owner thread. Injectable seam for tests."""
    global _worker
    with _worker_lock:
        if _worker is None or not _worker.thread.is_alive():
            _worker = _Worker()
        worker = _worker
    command = _Command(action=action, args=args)
    worker.commands.put(command)
    try:
        return command.reply.get(timeout=_COMMAND_TIMEOUT_S)
    except queue.Empty:
        return False, (
            "The browser did not respond in time - the page may still be "
            "loading. Try again, or say 'close the browser'."
        )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "action": {
            "type": "STRING",
            "description": (
                "'open' a site, 'read' the page, 'click' something, 'type' into "
                "a field, 'press' a key, 'back', 'status', or 'close'."
            ),
        },
        "target": {
            "type": "STRING",
            "description": (
                "For open: the site or URL. For click: the visible text of the "
                "link/button. For type: the field's label or placeholder. For "
                "press: the key name (Enter, PageDown)."
            ),
        },
        "text": {"type": "STRING", "description": "For type: what to write."},
        "submit": {
            "type": "STRING",
            "description": "For type: 'yes' to press Enter after typing.",
        },
    },
    "required": ["action"],
}


@tool(
    name="browser_control",
    description=(
        "Drive a real, visible desktop browser window across multiple steps. Never use "
        "this for a phone, Android device, or emulator; use android_control with "
        "open_url or web_search there. On the desktop, "
        "action='open' loads a site ('ebay', 'youtube.com', a full URL), "
        "'read' speaks what is on the page, 'click' follows a link or button "
        "by its visible text, 'type' fills a field (submit='yes' to search), "
        "'press' sends a key, 'back' goes back, 'close' ends the session. The "
        "browser stays open between calls, so chain steps: open, then type, "
        "then read. Use for 'search ebay for laptops', 'open the news and "
        "read the headlines'."
    ),
    parameters=_SCHEMA,
    timeout_seconds=45.0,
)
def browser_control(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    action = str(arguments.get("action") or "").strip().lower()
    if not action:
        return ToolResult.failure("Which browser action? Start with action='open'.")
    args = {
        "target": str(arguments.get("target") or "").strip(),
        "text": str(arguments.get("text") or "").strip(),
        "submit": "yes" if str(arguments.get("submit") or "").lower() in ("yes", "true") else "",
    }
    ok, message = _submit(action, args)
    return ToolResult.ok(message) if ok else ToolResult.failure(message)
