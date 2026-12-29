# Muharraqi

A real-time, voice-first personal AI assistant. You speak, it hears you while it
is still talking, it can interrupt itself, it can run tools on your machine, and
when the network drops mid-sentence it reconnects and carries on the same
conversation rather than meeting you as a stranger.

This is a ground-up rebuild of an earlier assistant ("Mark-XLIX"), written
against `SYSTEM_SPECIFICATION.md` as the source of truth.

> **Status: Step 1 of the rebuild — the core voice loop.**
> What works end to end today: bidirectional streaming audio, auto-reconnect
> with session resumption, function calling with one shipped tool, a
> token-guarded browser dashboard, a typed-settings layer, and an offline
> self-test that proves the whole loop with no key, no network, and no
> microphone.
>
> Not built yet (and deliberately *not* faked anywhere in the code): long-term
> memory, the anti-self-talk stack, the local brain council, self-modification,
> and microphone muting/barge-in gating. Endpoints that would serve those
> features return honest empties or `501`, never invented data.

---

## Table of contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [The run modes](#the-run-modes)
- [Architecture](#architecture)
- [How one conversation actually runs](#how-one-conversation-actually-runs)
- [Reliability: reconnect, resumption, and the error taxonomy](#reliability-reconnect-resumption-and-the-error-taxonomy)
- [Audio specification](#audio-specification)
- [The tool system](#the-tool-system)
- [The dashboard](#the-dashboard)
- [Configuration](#configuration)
- [File and directory layout](#file-and-directory-layout)
- [Dependencies and extras](#dependencies-and-extras)
- [Testing and quality gates](#testing-and-quality-gates)
- [Design commitments](#design-commitments)
- [Known gaps and roadmap](#known-gaps-and-roadmap)

---

## What it does

| Capability | State | Where it lives |
| --- | --- | --- |
| Full-duplex voice conversation (mic up, speech down, simultaneously) | working | `kernel/engine.py` |
| Streaming speech playback with sub-slice interrupt | working | `kernel/playback.py` |
| Barge-in: service-detected interruption silences queued speech | working | engine `Interrupted` handler |
| Manual interrupt on demand (API / code) | working | `engine.interrupt()` |
| Live transcripts of **both** sides, coalesced into one growing message per turn | working | Gemini adapter (streams word-by-word) → engine coalescer → `Presenter.transcript_delta` (dashboard grows one bubble; console/journal keep the finished line) |
| Function calling / tool use, run concurrently, under timeouts | working | `kernel/dispatcher.py` |
| Auto-reconnect with exponential backoff + jitter | working | `kernel/backoff.py` |
| Session resumption across drops (conversation survives) | working | `SessionResumptionUpdate` |
| Typed text injection into a live voice session | working | `engine.send_text()` |
| Press-to-talk voice messages from the browser | working | `POST /api/voice` |
| Browser dashboard, token-guarded on every route | working | `adapters/dashboard/` |
| Console presenter (ASCII, Windows-console safe) | working | `adapters/presenter/console.py` |
| Multi-surface display (console + browser at once) | working | `FanOutPresenter` |
| Offline self-test with a pass/fail verdict | working | `--offline` |
| Readiness report for the machine | working | `--check` |
| Typed, validated settings; unknown keys rejected | working | `config/settings.py` |
| Rotating file + stderr logging | working | `app/bootstrap.py` |
| Long-term memory: facts, journal, dialect KB, episodes | working | `memory/` + prompt steps |
| Session-end consolidation (Groq distiller, open loops) | working | `memory/consolidate.py` |
| Open full-duplex microphone: speak or interrupt without a key | working | continuous uplink + Gemini interruption events; optional gate in `kernel/engine.py` |
| Microphone mute toggle | working | `POST /api/mute` |
| Persistent reminders (survive restarts, overdue fire late) | working | `tools/reminder` |
| Proactive check-ins after user silence | working | engine `[PROACTIVE_CHECK]` pump |
| Speaks first on launch: greeting, pending reminders, top open loop | working | engine `[STARTUP_BRIEFING]` on the first connection only; `startup.greet` setting |
| Optional push-to-talk: hold Ctrl+Alt to talk when explicitly enabled | working | `adapters/hotkey.py` global hook → engine on-demand sessions, idle close; `push_to_talk` settings; `[ptt]` extra |
| Multi-provider key pool (Gemini + Groq spares) | later step | keys staged in `.env`, unread |

---

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate           # Windows;  source .venv/bin/activate elsewhere
pip install -e ".[live,web,telemetry,dev]"

muharraqi --check                # is this machine ready?
muharraqi --offline              # prove the loop works, with no key or hardware
muharraqi                        # talk to it for real
muharraqi --dashboard            # ...and watch it in the browser
```

Requires **Python 3.11+** — the engine uses `asyncio.TaskGroup`,
`BaseExceptionGroup`, `StrEnum` and structural `match`. `python -m muharraqi`
works identically to the `muharraqi` script.

---

## The run modes

### `--check` — readiness report

Prints exactly what is true about this machine and exits `0` only if a live
session is actually possible:

```
muharraqi 0.1.0
  data directory   : E:\SpeedLine\Muharraqi\data
  settings file    : ...\data\config\settings.json  (absent, using defaults)
  log file         : ...\data\logs\muharraqi.log
  model            : models/gemini-2.5-flash-native-audio-preview-12-2025
  voice            : Charon
  tools registered : 39 (android_control, android_task, browser_control, capability_catalog, ...)
  API key          : present
  speech backend   : installed
  audio backend    : NOT installed
```

Exit `1` plus a pointer to `--offline` when anything is missing. It never
guesses — each line is a live probe.

### `--offline` — the self-test

Runs the **real engine** against a scripted realtime backend and hardware-free
audio stand-ins. No API key, no network, no microphone, no speaker. The script
is not a mock bolted on for one test; it is a first-class adapter
(`adapters/realtime/scripted.py`) that reproduces the four behaviours hardest to
observe against a live service:

1. a session that **drops** mid-conversation, so the reconnect path really runs;
2. a **resumption handle** that must survive into the next connection;
3. a **tool call** that must be executed and answered;
4. an **interruption** that must silence queued speech.

Scene one greets, emits a handle, requests `system_status`, plays a 400 ms
220 Hz tone standing in for synthesized speech, then drops. Scene two proves the
reconnect carried the handle and can still speak. The scripted session also
*lingers* after its last event, as a real one does, so an in-flight tool has
time to return before the simulated drop.

It ends with a machine-checkable verdict:

```
--- self-test summary ---
  sessions opened      : 2
  microphone chunks up : 40
  audio played (bytes) : 19200
  tool calls answered  : 1
      system_status [ok] Windows 11, CPU load 7 percent, memory 61 percent used...
  resumption handles   : [None, 'scene-one-handle']

RESULT: PASS
```

`PASS` requires ≥2 sessions, audio actually played, ≥1 tool answered, **no**
failed tool, and a non-null handle carried into the last connection. The exit
code follows the verdict, so it is CI-usable as-is.

`--offline --dashboard` loops the scripted conversation indefinitely so the
browser face can be exercised end to end without spending a single API request.

### (default) — live

Opens a real Gemini Live session, opens the microphone and speaker, and talks.
`Ctrl-C` requests a clean stop — on POSIX through a loop signal handler so the
current session finishes rather than being torn down mid-sentence; Windows does
not implement that and falls back to `asyncio.run`'s `KeyboardInterrupt`.

### `--dashboard` — the browser face

Composable with both live and offline mode. See [The dashboard](#the-dashboard).

### Full CLI surface

| Flag | Default | Meaning |
| --- | --- | --- |
| `--version` | — | Print version and exit |
| `--check` | — | Readiness report, then exit (mutually exclusive with `--offline`) |
| `--offline` | — | Scripted backend; no network, key or hardware |
| `--dashboard` | off | Also serve the browser dashboard and print the access link |
| `--dashboard-host` | `127.0.0.1` | Bind address; `0.0.0.0` to reach it from a phone |
| `--dashboard-port` | `8765` | Dashboard port |
| `--max-sessions N` | unbounded (2 offline) | Stop after N connections — deterministic runs |
| `--log-level` | from settings (`INFO`) | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

Exit codes: `0` success or clean stop · `1` runtime failure, failed self-test, or
not-ready check · `2` configuration error at load time.

---

## Architecture

Imports point **inward**. Each layer may depend on those above it in this table
and never on those below.

| Layer | Contains | May import |
| --- | --- | --- |
| `core/` | Domain types and ports (`Protocol`s) | stdlib only |
| `kernel/` | Conversation engine, playback, dispatch, backoff | `core` |
| `tools/` | One folder per capability: schema + body together | `core` |
| `adapters/` | Speech provider, audio devices, presenters, dashboard | `core` |
| `config/` | Typed settings, path resolution, `.env` reader | `core` |
| `app/` | Composition root, CLI, logging | everything |

```
        adapters/          app/            (outer)
             |  implement   |  wires
             v              v
    core/ports.py  <---  kernel/  <---  tools/       (inner)
```

This is not a convention — `tests/test_architecture.py` parses every source file
with `ast` and fails the build if an import points the wrong way, if `core/`
touches a third-party package, if anything other than `app/` imports both the
kernel and the adapters, or if a shipped adapter stops satisfying the port it
claims.

### The ports (`core/ports.py`)

Six `typing.Protocol`s — structural, so an adapter satisfies one by *shape*,
with no base class and no registration step:

| Port | Contract |
| --- | --- |
| `RealtimeClient` | `connect(SessionConfig)` → async context manager yielding a session |
| `RealtimeSession` | `send_audio`, `end_audio_turn`, `send_text`, `send_tool_results`, `events()` |
| `AudioSource` | `.format`, `stream()` → async iterator of PCM chunks |
| `AudioSink` | `.format`, `open()`, `write(pcm)` |
| `Presenter` | `state_changed`, `user_said`, `assistant_said`, `transcript_delta`, `tool_started`, `tool_finished`, `notice`, `problem` |
| `Clock` | `monotonic()`, `sleep()` — injectable so no test ever really sleeps |

Because the kernel talks only to these, the entire conversation loop is driven
by a scripted backend in the test suite — which is exactly how reconnect,
resumption, interruption and tool-call paths are verified.

`SessionConfig` bundles model, system instruction, tool roster, voice, both
audio formats, the resumption handle, and a `compress_context_window` flag. It
is assembled **fresh per connection**, never reused.

### The provider-neutral event vocabulary (`core/conversation.py`)

Every speech backend has its own message shape; adapters translate into these
seven frozen dataclasses so the kernel never learns a vendor's schema:

`AudioDelta` · `UserTranscript` · `AssistantTranscript` · `ToolCallsRequested` ·
`TurnComplete` · `Interrupted` · `SessionResumptionUpdate`

And one closed state set, rendered identically by every surface:

`ConversationState` = `starting` → `connecting` → `listening` ⇄ `thinking` ⇄
`speaking` → `reconnecting` → `stopped`

Transitions are de-duplicated: a transition that did not happen is never emitted.

---

## How one conversation actually runs

Two nested loops.

**The supervisor** (`ConversationEngine.run`) owns session *lifetime*. Realtime
sockets drop routinely — minutes, not hours — so a drop is normal operation, not
an error path. It reconnects with backoff, replays the newest resumption handle,
and stops only when told to or on a failure reconnecting cannot fix.

**The session** (`_run_session`) owns exactly one connection and runs three
concurrent pumps inside an `asyncio.TaskGroup`:

```
microphone ──▶ session.send_audio()                       (uplink)
session.events() ──▶ transcripts / playback / tool calls  (downlink)
playback queue ──▶ speaker                                (output)
```

Cancelling any one tears down all three together, which is what makes a dropped
socket a clean restart rather than a leak. When the event stream ends, an
internal `_SessionClosed` signal collapses the group; the engine then unwraps
the resulting `ExceptionGroup` down to the real leaf cause before deciding what
to do — "unhandled errors in a TaskGroup" tells an operator nothing, while the
`ConnectionError` inside it tells them everything.

Tool calls are spawned as their own task inside the group, so audio and further
events keep flowing while a tool works.

---

## Reliability: reconnect, resumption, and the error taxonomy

### Error taxonomy (`core/errors.py`)

| Exception | Supervisor response |
| --- | --- |
| `ConfigurationError` | Fatal at startup — a human must fix it |
| `TransientSessionError` | Retry forever with backoff (network blips, resets, idle timeouts) |
| `StaleResumptionError` | Drop the handle, reconnect **cold and immediately** (no backoff) |
| `FatalSessionError` | Stop and report (rejected key, bad model, malformed tool schema) |

Collapsing transient and fatal is how an assistant ends up silently
reconnect-looping against a credential it will never be granted. The Gemini
adapter classifies raw provider exceptions into this taxonomy by matching known
markers — `api key not valid`, `api_key_invalid`, `permission_denied`,
`unauthenticated`, `invalid authentication` → fatal; WebSocket `1007` /
`invalid argument` → stale resumption; everything else → transient.

### Backoff (`kernel/backoff.py`)

Pure and injectable — the random source is a constructor argument, so the whole
schedule is deterministic under test.

- `delay(attempt) = min(initial × multiplier^(attempt-1), max)`
- jitter: uniform ±`jitter_ratio` around that base, clamped to `[0, max]`
- **reset on health**: a session that survived `healthy_session_seconds` resets
  the streak, so the next drop starts from scratch instead of inheriting an old
  60-second delay.

Jitter is not decoration: without it an outage makes every client retry in
lockstep and hammer the endpoint the instant it returns.

### Session resumption

The config is rebuilt *per connection* (`_build_config`), so every connect
carries the newest handle **and** the current tool roster — not the ones that
were true when the process started. A `SessionResumptionUpdate` is stored only
when the server marks it `resumable`. Context-window compression (sliding
window) is requested on every connect, because without it the session is
terminated mid-sentence once the window fills — and a large system prompt fills
it quickly. Each connect also builds a fresh SDK client, so no stale HTTP state
is inherited from a socket that just failed.

---

## Audio specification

Fixed by the realtime protocol, encoded once in `core/audio.py` so no `* 2` or
`/ 24000` appears anywhere else:

| Direction | Rate | Channels | Sample format | MIME |
| --- | --- | --- | --- | --- |
| Microphone → service | 16 000 Hz | 1 (mono) | s16le | `audio/pcm;rate=16000` |
| Service → speaker | 24 000 Hz | 1 (mono) | s16le | `audio/pcm;rate=24000` |

- **Capture block**: 1024 frames ≈ **64 ms** at 16 kHz — responsive without
  making per-chunk overhead matter. Configurable.
- **Interrupt latency**: `INTERRUPT_LATENCY_MS = 50`. Incoming speech is cut
  into ~50 ms frame-aligned slices on the way into the queue, so an interrupt
  discards everything downstream and silence follows within one slice. Handing a
  whole synthesis chunk to a blocking device write would mean the assistant
  keeps talking for the rest of that chunk no matter what you do.
- **Playback queue**: bounded at 2048 slices, applying **backpressure** rather
  than dropping — silently discarding speech mid-sentence is worse than briefly
  slowing the receive loop.
- **Speech-end detection**: 250 ms of queue silence flips `speaking` →
  `listening`; long enough to bridge network jitter between chunks, short enough
  that the state flips back promptly.
- **Microphone queue**: 64 chunks, dropping the *oldest* frame when full —
  bounded latency beats an ever-growing backlog when the uplink stalls.
- `clear()` is deliberately **synchronous**: an interrupt runs on the event loop
  and must not yield control before the audio is gone.
- `next_slice()` uses `asyncio.timeout`, **not** `asyncio.wait_for` — `wait_for`
  wraps the awaitable in a new task, and cancelling the player through that
  extra layer (which happens on every teardown) deadlocks against the task group
  waiting for it.
- Framing is always frame-aligned; `iter_frames` never splits a sample and never
  drops a trailing partial chunk.

### The microphone gate

An open microphone next to a speaker makes the assistant hear itself. The
service reads that as the user barging in, fires `Interrupted`, and the engine
dutifully clears the playback queue — so a reply dies after a word or two. The
gate closes the uplink whenever speech is queued or playing, and for
`_ECHO_TAIL_S` (0.6 s) after the last sample, because speakers lag the write and
rooms keep ringing.

Gated audio is **dropped, not buffered**: stale audio from while the assistant
was talking is worse than none, and delivering it late would interrupt whatever
it says next.

The gate is **off by default**, giving a full-duplex conversation: the
microphone remains live while Muharraqi speaks, and real user speech can trigger
an immediate interruption. Headphones or system acoustic echo cancellation are
recommended. Set `audio.suppress_microphone_while_speaking` to `true` if speaker
echo causes false interruptions. `POST /api/mute` (the dashboard's 🔇 button)
still closes the microphone outright when privacy is needed.

### Threading boundary

PortAudio callbacks run on their own thread and must never block or touch loop
objects, so captured frames cross into asyncio via `loop.call_soon_threadsafe`.
Device *writes* block until the buffer accepts the data, so they go to a worker
thread via `asyncio.to_thread` rather than stalling the loop.

---

## The tool system

A tool is the only way the assistant affects the world, and **one tool is one
folder**: `tools/<name>/tool.py` holds the schema and the body together. Adding
a capability touches nothing else; deleting the folder removes it cleanly.

```python
from muharraqi.core.tools import ToolResult
from muharraqi.tools.registry import tool

@tool(
    name="system_status",
    description="Report this computer's current health...",
    parameters=None,          # no-argument tool
    timeout_seconds=10.0,
)
def system_status(arguments, context) -> ToolResult:
    return ToolResult.ok("Windows 11, CPU load 7 percent, ...")
```

The decorated function is returned **unchanged**, so it stays directly callable
in unit tests without going through the registry at all.

**Discovery** walks `muharraqi.tools`, imports every sub-package's `tool`
module, and adopts what registered. A slice that fails to import is *reported
and skipped* — one malformed tool must never stop the assistant starting — while
a **duplicate name raises**, because a silently overridden tool is precisely the
bug a registry exists to prevent. Declarations are emitted in sorted order so
diffs stay readable.

**The empty-schema guard.** A no-argument tool must omit `parameters` entirely;
sending `{"type": "OBJECT", "properties": {}}` makes the realtime API close the
whole socket with a protocol error — which presents as the entire assistant
dying the moment one no-argument tool is registered. That rule is enforced once,
at a single chokepoint in `ToolSpec.declaration()`, and simply used everywhere.

**Dispatch** (`kernel/dispatcher.py`) runs bodies on a **dedicated**
`ThreadPoolExecutor` (8 workers, `muharraqi-tool` threads) — not asyncio's
default executor, because a tool that overruns its timeout cannot be
force-killed and the loop joins its *default* executor before closing.
Isolating tools means one stuck tool delays neither the loop's work nor its
shutdown. All requested calls run concurrently via `asyncio.gather`, each under
its own spec's timeout. Every failure mode becomes a spoken, honest result
rather than an exception that kills the session:

| Failure | Result text |
| --- | --- |
| Unknown tool | `There is no tool called 'x'. Available tools: …` |
| Body raised | `The x tool failed: <exception>` |
| Timed out | `The x tool did not finish within N seconds, so I stopped waiting for it.` |

`ToolResult` carries `failed` as an explicit **field**, never inferred from
prose, plus `silent` for results the model should use but not read aloud. A body
may return a bare string, which means success. Tools receive a `ToolContext`
(currently the presenter, with a never-raising `log()`), so a tool never imports
a concrete speaker, window, or HTTP client — and grows by adding a field there,
not an import inside a tool body.

### Shipped tools (39)

| Tool | What it does |
| --- | --- |
| `system_status` | OS, CPU load, memory, free disk, core count in one speakable sentence; degrades honestly without `psutil` |
| `open_web` | Open a URL or web search in the default browser |
| `open_app` | Launch a Windows app: alias table → PATH → fuzzy Start-Menu shortcut search |
| `weather` | Current conditions via Open-Meteo (no key, stdlib HTTP); defaults to Muharraq, Bahrain |
| `dice_roll` | Roll a six-sided die: one random whole number 1–6 from OS entropy. No randomness source → honest failure; a value off the die is refused, never spoken |
| `coin_flip` | Flip a fair coin: `heads` or `tails` from OS entropy. No randomness source → honest failure; anything other than the two sides is refused, never spoken |
| `reminder` | Persistent timed reminders (`data/state/reminders.json`), re-armed at startup, **spoken aloud when they fire** via the system-message channel. Overdue ones fire shortly after startup marked late. Up to 30 days |
| `mic_check` | Input-device roster, default device, and a 0.4 s live capture that says signal vs silence |
| `failure_report` | Append-only JSONL ledger of every command that could not be fulfilled; `record` is silent, `report` answers "what failed?". Also feeds the dashboard's `/failures-data` |
| `save_memory` | Silent writes to the facts store; `category='dialect'` grows the Bahraini KB |
| `memory_status` | Search all memory layers at once, or a status summary |
| `web_search` | Gemini Google Search grounding on the **existing** API key (no setup); optional Tavily/Brave fallbacks; refuses rather than inventing |
| `terminal` | Run any shell command / CLI (git, pip, `code`); refuses format/recursive-delete/shutdown; output truncated |
| `file_controller` | list/read/write/create/delete/move/copy/rename; delete & overwrite need `confirm=true` |
| `computer_settings` | Volume (pycaw), brightness (SBC), Wi-Fi (netsh), lock; each degrades per-capability |
| `computer_control` | Blind keyboard/mouse: type, hotkey, press, click, scroll (pyautogui) |
| `android_control` | USB/wireless connection setup and read-only Android diagnostics: status, pairing, app discovery, UI text, screenshots and media state. Direct inputs are rejected in code; every phone interaction must use `android_task` |
| `android_task` | Bounded screen-aware phone/social-media worker. Reads the real foreground app, UI controls and screenshot, plans one action with Gemini vision, rechecks its target and independently verifies completion. Start/status/stop, native-app discovery and website fallback; sensitive actions pause for user review on `/phone` |
| `computer_use` | SIGHTED desktop operator: OpenAI's GA computer-use integration (`gpt-5.6` + the `computer` tool) screenshots the screen and clicks/types/scrolls in a loop until a whole desktop task is done (`operator` extra + `OPENAI_API_KEY`). Answers **at once** and works in the background, narrating working turns and speaking the outcome as `[SYSTEM_ALERT]`s — no minutes of silence, and the report survives a push-to-talk session idling out mid-run. One run at a time. Desktop only — web tasks stay on `browser_control`. Corner failsafe aborts; service safety checks stop the run unless the user confirmed. The old `computer-use-preview` model was retired 2026-07-23; if OpenAI renames again, the tool says so instead of reading a 404 aloud |
| `multi_terminal` | Named background jobs: start/read/list/stop; shares terminal's refusal list |
| `screen_process` | Screenshot → Gemini vision; "read the error on my screen" |
| `youtube_video` | Play/search/trending via browser; honest that summarize isn't built |
| `second_mind` | Local knowledge vault (`data/state/second_mind/`): `remember` whole pieces of knowledge, `recall` them by keyword later. Arabic + English normalised; fully offline, never invents |
| `manage_monitor` | Displays themselves: screens off/on (`SC_MONITORPOWER` broadcast), per-monitor brightness by index or name, status |
| `video_understand` | Watch a video and answer about it: a **local file** (inline under ~19 MB, Files API above), a **YouTube link** (watched by Gemini server-side, no download), or a link from **any other platform** (fetched with yt-dlp into `data/state/video_cache`, then watched). Rotating Gemini key pool; public videos only, login-walled links refused honestly |
| `file_processor` | Read PDFs / Word / Excel / text locally (`files` extra), answer questions via Gemini; short files read back with no model call |
| `code_helper` | `write` new code (never overwrites), `explain` a file, `fix` into a `_fixed` sibling leaving the original untouched |
| `browser_control` | A real visible Chromium (Playwright, `browser` extra) with its own persistent profile, driven across calls: open/read/click/type/press/back/close. One dedicated thread owns the browser; tool calls queue commands to it |
| `self_query` | "What can you do?" answered from the **live registry**, never memory: the grouped roster, per-tool detail (arguments, timeout) by fuzzy name, and `topic='prompt'` speaks the prompt-assembly self-audit |
| `self_edit` | Edits its own source through the **selfcode airlock** (`tools/selfcode.py`): project tree only (src/ + tests/, .py only), secrets refused by name, every change backed up → compile-checked → auto-rolled-back on failure. read/edit/write/rollback |
| `self_develop` | **Delegates to Claude Code.** Writes a brief, opens a visible terminal at the project running `claude -p` (edits auto-accepted; pytest/ruff/mypy/git allowed), returns at once; when Claude's `SUMMARY:` line comes back it is spoken via the alert channel and a spine-guarded restart follows (`restart='no'` to skip). `new_tool`, `improve`, or a bare goal; `status` lists jobs |
| `self_expand` | Shallow-clones the GitHub repo into `data/state/external_repos/` (honest errors: no git, clone failed; an existing clone is reused), then hands the integration as an `ext_*` slice to Claude Code the same way; restart once it confirms. The brief licenses an honest refusal for non-Python or un-integrable repos |
| `self_heal` | `scan` lists log tracebacks + the failure ledger (instant, local). `check` runs the full test suite in the background and hands any failure to Claude Code; `fix` hands one scanned error. **Loop protection kept:** the same signature healed twice is refused |
| `learn_capability` | Learn a technique from a URL (video via video_understand, article via fetch): name, steps, and — only when genuinely automatable — a compile-checked script. Broken scripts degrade to honest knowledge |
| `capability_run` | Run a learned capability: scripts execute in a subprocess (real output spoken), knowledge recites its steps — never pretends to run |
| `capability_catalog` | Lists everything learned at runtime, each marked runnable or knowledge-only |
| `skill_installer` | Installs `.skill` bundles (zip + skill.json manifest). Everything validated before install; members read from inside the archive (no zip-slip); broken entry scripts refuse the whole bundle |
| `feature_hub` | The integration index: live tools, grafted ext_* tools, learned capabilities, skills, cloned repos — and what is on disk **waiting for a restart** |
| `restart_self` | Relaunches to apply changes. **Spine guard:** refuses to restart while any source file is unparseable (can never brick itself). Writes a restart marker that the prompt pipeline injects on boot, so it wakes knowing the restart worked |

The reminder path introduced a small piece of engine plumbing worth knowing:
`ToolContext.alert()` → `engine.post_system_message()` is a **thread-safe,
fire-and-forget channel** any tool can use to speak into the conversation later
(monitors and proactive checks will use the same path). If no session is live,
the alert falls back to the presenter — it is never silently lost.

---

## The personality

The assistant is **محرقي (Muharraqi)** — JARVIS is its English alias — owned by
Ahmed, speaking Bahraini Gulf Arabic (the Muharraq tongue) or English, never
both in one reply. The persona was carried over from the previous project's
`prompt.txt` into `kernel/personality.py`: caveman brevity (1–2 spoken
sentences), the honesty doctrine (never claim success without a tool result
this turn), silence discipline (never answer echo or garbled transcripts), the
injected-message protocols (`[SYSTEM_ALERT]`, `[STARTUP_BRIEFING]`,
`[PROACTIVE_CHECK]`), and the two-doors rule (conversation → answer directly;
task → plan silently, then execute).

Deliberately pruned in the move: every instruction about tools that do not
exist in this rebuild (radar, screen vision, OS control, web search, memory
saves) and the multi-provider failover promise — the honesty doctrine applies
to us when writing its instructions too. The capability manifest step tells it
what it can actually do instead.

**Assembly** (`kernel/prompt.py`) runs fresh on every (re)connect as named,
individually guarded steps — dynamic context first, persona last:

1. `time` — live date/time
2. `identity` — names outrank anything hardcoded
3. `capability_manifest` — the real tool roster, plus "these are ALL you have"
4. `self_prompt_discipline` — the spoken-order planning rule
5. `base_personality` — always last

A step that raises is skipped and recorded, never fatal — one broken store
cannot stop the assistant from connecting. `--check` prints the audit
(`personality : 5 part(s): …`), so a silently shrunken persona is visible.
The old pipeline's remaining steps (memory, lessons, dialect KB, journal tail,
…) land as new entries in `STEPS` when their subsystems arrive.

`realtime.system_instruction` in settings is now `null` by default (= use the
built-in personality). A string there replaces only the base-personality step;
the dynamic steps still wrap it.

## Memory

Four plain-file stores under `data/state/` — memory you can open in Notepad
and audit, per the honesty doctrine:

| Store | File | What it holds |
| --- | --- | --- |
| Facts | `memory.json` | Durable facts saved by the `save_memory` tool (silently, mid-conversation) |
| Journal | `journal.jsonl` | Every conversation line, appended live by a journal presenter |
| Dialect KB | `dialect.md` | Bahraini words/jokes Ahmed teaches (`save_memory(category='dialect')`) |
| Episodes | `episodes.jsonl` | Distilled sessions: summary, lessons, **open loops**, importance |

**The live half**: a `JournalPresenter` rides the same fan-out as the console
and browser, recording user/assistant lines and tool outcomes (not reconnect
chatter). Live engine only — offline scripted dialogue never pollutes memory.

**The sleep half**: on shutdown (`Ctrl-C` included), `memory/consolidate.py`
reads only the journal lines added since the last run (a byte offset tracks
this) and asks a cheap Groq model — the spare `MUHARRAQI_GROQ_API_KEYS`, never
the voice loop's quota — to distill them into one episode. Open loops are the
point: unfinished business the assistant can follow up on next session. Too
little new journal → honestly skipped; no key → honestly skipped; a failed
distillation leaves the offset alone so those lines stay eligible. Retries
walk the key pool with rising temperature, because Groq's JSON mode rejects
its own occasional malformed generation (HTTP 400 `json_validate_failed`) and
identical sampling would repeat the mistake.

**Back into the prompt**: four steps in the pipeline — `long_term_memory`,
`dialect`, `episodes`, `journal_tail` — inject the stores on every (re)connect,
between the capability manifest and the persona. Empty stores are skipped, not
faked; `--check` shows exactly which parts injected. The journal tail is a
bounded read of the file's last 64 KB, so a journal that has grown for months
never slows a reconnect, and trimming always keeps the *newest* lines.

Two tools front the layer: `save_memory` (silent writes; facts need a key,
dialect appends) and `memory_status` (search all layers at once, or a status
summary). Reads answer from the real files, so the spoken answer is auditable
against the disk.

## The dashboard

`--dashboard` serves the visual face at `http://127.0.0.1:8765`. The exact link,
including an access key minted for that run, is printed at startup.

**Every route requires that key** — the pages, the API and the WebSocket alike.
This is a deliberate departure from the previous implementation, which handed a
full-privilege token to anyone who could load the page. The token is
`secrets.token_urlsafe(24)`, minted per process, never persisted to disk, and
compared with `secrets.compare_digest` so a check cannot leak its prefix. Supply
it as `?key=` (page and API), `Authorization: Bearer …` (API), or `?token=`
(socket).

The first page opened with the key also sets a **session cookie** carrying it,
and every guard accepts that cookie too. That is what lets the restored
screens' plain links (`/core`, `/vault`, …) and bare data polls work without a
key in every URL — one keyed visit unlocks the whole set for that browser,
while a visitor with neither key nor cookie still gets 401 everywhere.

`--dashboard-host 0.0.0.0` reaches it from a phone on the same network; the LAN
URL is printed too, and the key is still required.

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /`, `GET /dash` | `?key=` | The page. `__TOKEN__` is substituted server-side into the HTML the page uses for its own fetches and socket. A miss returns a plain-text 401 explaining where the link came from |
| `GET /static/*` | — | Page assets (vendored `three.min.js`) |
| `WS /ws` | `?token=` | Live event stream out, typed commands in; unauthorised gets close code `4001` |
| `POST /api/command` | key/bearer | Inject typed text. `400` if empty, `503` when not connected — honestly undelivered, not silently dropped |
| `POST /api/voice` | key/bearer | One press-to-talk recording as raw s16le mono PCM @ 16 kHz. `400` empty, `413` over 120 s, `503` not connected |
| `POST /api/interrupt` | key/bearer | Silence the assistant; returns how many slices were dropped |
| `POST /api/mute` | key/bearer | Toggle the local microphone; returns the resulting `muted` state |
| `GET /sysinfo` | key/bearer | OS, uptime, connected clients, plus CPU/mem/procs when `psutil` is installed |
| `GET /selftalk-data` | key/bearer/cookie | Real events only: the failure ledger, the Claude job folders, distilled episodes — never an invented monologue |
| `GET /failures-data` | key/bearer/cookie | The failure ledger as JSON |
| `GET /healthz` | **none** | Liveness only; reveals nothing else |

### The screens

The screens from the previous project are back — thirteen restored alongside
the main dashboard, served byte-for-byte from `static/` with the token
substituted at serve time, plus a small floating menu injected into every page
for switching between them. (The old `login`/`app` pair stayed behind: their
device-login stack is what the single-token model replaced.)

| Route | Screen | Fed by |
| --- | --- | --- |
| `/dash` | The main dashboard: chat, mic, thinking panel | the WebSocket + `/api/*` |
| `/hub` | The unified command hub | most data endpoints below |
| `/live` | Live mind & Claude activity | `/selftalk-data`, `/api/brain-status`, `/api/claude-activity` |
| `/answer` | Fullscreen latest answer | `/api/last-answer` (falls back to the journal's last spoken line) |
| `/core`, `/neural`, `/mesh` | Animated visual faces | the WebSocket (state), or nothing |
| `/graph` | The knowledge graph | `/graph-data` — real tools, facts, vault notes, capabilities |
| `/network`, `/2brain` | The codebase as a neural network | the REAL source tree, injected at serve time + `/filetree-data` |
| `/mind` | The 3D three-brain core | `/selftalk-data` |
| `/terminals` | The background-jobs board | `/terminals-data` + `POST /api/terminal` (wired to `multi_terminal`) |
| `/vault` | Learned capabilities & lessons | `/vault-data` |
| `/radar` | The spatial-radar HUD | `/radar-data` — which **honestly reports the radar service is not built here**; the HUD renders empty rather than inventing devices |
| `/welcome` | The launch splash | redirects to `/dash` on this server |

The hub's one-click *Claude diagnosis* button (`POST /api/claude-report`)
starts a **read-only** delegation brief — assess, never edit — whose SUMMARY
lands on the answer screen. Data the rebuild does not have (the brain bridge,
device transfer) answers with an honest empty or a plain "not built yet",
never with fabricated content.

### Press-to-talk voice messages

The 🎤 button works the way a messaging app does: **tap once to start
recording, tap again to send.** Nothing leaves the browser until that second
tap — this replaced an earlier open-mic stream, because an always-hot
microphone uploads audio the user never chose to send.

The page captures through `AudioContext` at 16 kHz (`AudioWorklet`, falling
back to `ScriptProcessor` on older mobile browsers), resamples and quantises to
signed 16-bit locally, buffers the clip in memory, and posts the whole thing to
`/api/voice` as `application/octet-stream`. The engine then streams it up in
64 ms microphone-sized chunks — a long clip cannot monopolise the uplink — and
calls `end_audio_turn()`, which pads the clip with 1.2 s of silence. That
padding is load-bearing: a clip has no trailing silence for the service's
activity detection to notice, and the protocol's own `audio_stream_end` flag
ends the client's whole audio *stream* — the service answers and then closes
the session, losing the reply whenever teardown wins the race.

While recording, the button turns red and pulses, the status line counts up in
tenths of a second, and the orb reacts to your voice level so it is obvious the
microphone is genuinely live. Recordings under 0.25 s are treated as mis-taps;
at the 120 s ceiling the clip is **sent** rather than truncated. If there is no
live session the server answers `503` and the page says "Not sent" — it never
shows a message as delivered when it was not.

Because it uses the *browser's* microphone, this works from a phone on the same
network even when the machine running Muharraqi has no microphone of its own.

> **The desktop microphone is still live** in live mode, so the model hears the
> room alongside your clips. Use the dashboard's 🔇 MUTE button to close it and
> talk only through press-to-talk.

**The hub** (`dashboard/hub.py`) is split out from the HTTP server on purpose:
it is plain asyncio with no web framework in sight, so fan-out, replay and
back-pressure are testable without opening a socket. It:

- is itself a `Presenter`, so it plugs into the engine through the same port the
  console uses — the server holds **no** intelligence;
- fans out concurrently, so one slow browser never delays the others;
- drops dead sockets silently (a closing browser is normal, not exceptional);
- replays the last **200** log entries to a newly connected browser, current
  state first so the page paints correctly before any history;
- is safe to publish into from any thread, via a bound loop and
  `call_soon_threadsafe`;
- echoes a typed command immediately so you see your own words without waiting
  for the service to transcribe them back — but **only if it was delivered**.

Console and browser run together via `FanOutPresenter`, where one broken display
never stops the others and never reaches the audio path.

The served page is carried over byte-for-byte from the previous project, so the
server implements the protocol that page already speaks rather than editing
160 KB of HTML. Two framework details are load-bearing and documented in the
source: this module deliberately omits `from __future__ import annotations`
(FastAPI resolves route annotations through module globals, and postponed
annotations would make every route answer 422), and it neutralises whichever
signal-capture mechanism the installed uvicorn version has so uvicorn cannot
steal `Ctrl-C` from the CLI that owns process shutdown.

---

## Configuration

Precedence, lowest to highest: **dataclass defaults → `settings.json` →
environment variables** — and a real shell variable always beats `.env`.

Settings are **typed dataclasses, validated at load time**. A misspelled key is
an error naming the file and listing the valid keys; a wrong type is rejected;
malformed JSON names the file. Nothing is ever silently defaulted.

```jsonc
{
  "log_level": "INFO",

  "realtime": {
    "model": "models/gemini-2.5-flash-native-audio-preview-12-2025",
    "voice": "Charon",
    "system_instruction": "You are Muharraqi, a concise, professional voice assistant."
  },

  "audio": {
    "input_device": null,          // name or index; null = system default
    "output_device": null,
    "capture_block_frames": 1024,
    "suppress_microphone_while_speaking": false
  },

  "proactive": {
    "idle_minutes": 30.0            // one [PROACTIVE_CHECK] per exchange; 0 disables
  },

  "push_to_talk": {
    "enabled": false,                // true restores hold-Ctrl+Alt mode
    "hotkey": "ctrl+alt",
    "idle_close_seconds": 30.0
  },

  "reconnect": {
    "initial_delay_seconds": 1.0,
    "max_delay_seconds": 60.0,
    "multiplier": 2.0,             // must be >= 1.0
    "jitter_ratio": 0.2,           // must be in [0.0, 1.0)
    "healthy_session_seconds": 30.0
  }
}
```

Copy `settings.example.json` → `data/config/settings.json`. Every key is
optional. The default system instruction is deliberately small for Step 1 and
already encodes the honesty rule: *use the tools you are given rather than
guessing; never claim you did something unless a tool returned that result this
turn.*

### Secrets

The API key is deliberately **refused** if placed in `settings.json`, so that
file stays safe to share or commit. Sources, in order:

1. `MUHARRAQI_API_KEY`, then `GEMINI_API_KEY`, then `GOOGLE_API_KEY` — from the
   real environment or a project-root `.env`;
2. `data/config/secrets.json` as `{"api_key": "..."}`.

Missing? `require_api_key()` raises an error naming every accepted variable and
the exact secrets path. `.env` parsing is hand-rolled (about a dozen lines)
rather than pulling in `python-dotenv`, keeping the core dependency-free; it
handles comments, blanks, `export ` prefixes and one surrounding quote pair, and
never raises on an unreadable file.

Other environment variables: `MUHARRAQI_DATA_DIR` (relocate all state),
`MUHARRAQI_LOG_LEVEL` (override log level).

### Logging

Root logger → stderr (so logs never interleave with the transcript on stdout)
plus a rotating file at `data/logs/muharraqi.log` — 2 MB × 3 backups, UTF-8.
`configure_logging` is idempotent: it replaces its own handlers rather than
stacking duplicates on re-entry.

---

## File and directory layout

Code and state never share a directory. Everything the program writes lives
under one `data/` root — inspectable by a human, deletable wholesale, and
already `.gitignore`d. One module (`config/paths.py`) knows the layout, so
moving the root is one edit rather than a search across the codebase.

```
Muharraqi/
├── pyproject.toml                # packaging, extras, ruff/mypy/pytest config
├── conftest.py                   # puts src/ on sys.path; no install needed to test
├── settings.example.json         # annotated template
├── .env                          # secrets (git-ignored)
├── src/muharraqi/
│   ├── core/                     # stdlib-only domain
│   │   ├── audio.py              # AudioFormat, framing, the two fixed formats
│   │   ├── conversation.py       # ConversationState + the 7 session events
│   │   ├── errors.py             # transient / fatal / stale-resumption taxonomy
│   │   ├── ports.py              # the 6 Protocols + SessionConfig
│   │   └── tools.py              # ToolSpec / ToolCall / ToolResult / ToolInvocation
│   ├── kernel/                   # orchestration; imports core only
│   │   ├── engine.py             # supervisor + session, three pumps
│   │   ├── personality.py        # who محرقي is: the base persona text
│   │   ├── prompt.py             # named, guarded prompt-assembly steps
│   │   ├── playback.py           # slicing queue, instant interrupt
│   │   ├── dispatcher.py         # threaded, timed, honest tool execution
│   │   └── backoff.py            # exponential backoff with jitter
│   ├── tools/
│   │   ├── registry.py           # @tool decorator, discovery, declarations
│   │   ├── context.py            # what every tool receives besides its args
│   │   └── system_status/tool.py # the shipped slice
│   ├── adapters/
│   │   ├── realtime/gemini_live.py   # the ONLY vendor-SDK-aware module
│   │   ├── realtime/scripted.py      # network-free backend for tests & self-test
│   │   ├── audio/devices.py          # PortAudio mic + speaker
│   │   ├── audio/offline.py          # SilentSource, CapturingSink
│   │   ├── presenter/console.py      # ASCII console + RecordingPresenter
│   │   ├── presenter/composite.py    # FanOutPresenter
│   │   └── dashboard/{hub,server}.py + static/
│   ├── config/{settings,paths,dotenv}.py
│   └── app/{cli,container,bootstrap}.py    # the composition root
├── tests/                        # Offline unit/integration tests; no phone or API calls
└── data/                         # ← all mutable state (git-ignored)
    ├── config/{settings.json,secrets.json}
    ├── logs/muharraqi.log
    └── state/                    # memory, journals, catalogues (later steps)
```

Wiring lives entirely in `app/container.py` — manual dependency injection,
constructor arguments assembled in one place. Every collaborator (registry,
presenter, client, source, sink) is overridable, which is what makes the engine
testable without patching.

---

## Dependencies and extras

**The kernel and the domain core depend on nothing but the standard library.**
Every third-party package belongs to an adapter and is therefore optional.

| Extra | Packages | Needed for |
| --- | --- | --- |
| *(none)* | — | The whole test suite, `--offline`, `--check` |
| `live` | `google-genai>=1.0.0`, `sounddevice>=0.4.6` | Real speech API and real audio hardware |
| `web` | `fastapi>=0.110`, `uvicorn>=0.27`, `websockets>=12.0` | The browser dashboard |
| `telemetry` | `psutil>=5.9` | Real CPU/memory in `system_status` and `/sysinfo` |
| `control` | `pyautogui`, `pillow`, `pycaw`, `comtypes`, `screen-brightness-control` | Desktop control: `computer_control`, `computer_settings`, `screen_process` capture, `manage_monitor` brightness |
| `files` | `pypdf>=4.0`, `python-docx>=1.1`, `openpyxl>=3.1` | Document reading in `file_processor` |
| `browser` | `playwright>=1.40` (then once: `playwright install chromium`) | `browser_control` |
| `operator` | `openai>=1.68`, `pyautogui`, `pillow`, `pyperclip` | The `computer_use` sighted desktop operator |
| `video` | `yt-dlp>=2024.4` | Non-YouTube video links in `video_understand` (YouTube needs nothing extra) |
| `dev` | `pytest>=8.0`, `ruff>=0.5`, `mypy>=1.10` | Tests, lint, type-check |

`android_control` has no Python dependency. It requires the external Android
SDK Platform-Tools (`adb`). USB phones are discovered automatically after the
phone approves this computer. For Android 11+ wireless debugging it can discover
services, pair once with the six-digit code shown by Android, and connect using
the connection address shown by the phone. It can also switch an attached USB
phone to legacy Wi-Fi ADB on port 5555. The tool checks PATH and Android Studio's
standard SDK folder automatically.

`android_control` is connection/read-only access only. Model calls to `tap`,
`click_text`, keys, typing, opening apps/URLs, playback and ad-skipping primitives
are rejected before ADB runs. No argument can enable direct input. All interactions,
including a single Share or Skip request, use `android_task` with the original
user request. A text dump alone is not image analysis. Opaque WebViews require
visual targeting, not guessed labels or coordinates. No app download is required.

### Screen-aware phone tasks and social apps

`android_task` is the high-level phone route. It runs one job at a time and shares
the same ADB lock as `android_control`. It supports generic UI navigation across
installed applications, with discovery hints for YouTube, Instagram, Facebook,
TikTok, X, WhatsApp, Telegram, Snapchat, Messenger, Threads, LinkedIn, Reddit,
Pinterest and Discord. Hints are **not** an installation or compatibility claim.
Absent apps can use a website when the task permits; login and mobile-site
limitations are reported rather than worked around by installing software.

To run the **voice-first assistant with the main dashboard and phone board**:

```powershell
py -3.13 -m muharraqi.app.phone
```

Open the main dashboard link printed at startup and speak into the computer's
microphone. Speech is the primary input; no typing or Start button is required.
The normal defaults listen continuously, including while the phone task runs.
The main dashboard and `/phone` share one conversation, microphone and worker.
The phone board shows actual microphone streaming status, heard/spoken text,
progress, the latest observed screen, a bounded log, verification and Stop.
Sensitive-step confirmations and final results are announced through that same
voice session. Manual text/serial input is an optional collapsed diagnostic panel.
For a **silent diagnostic board only**, explicitly add `--dashboard-only`; this
does not start the microphone. Connection/pairing remains available
through `android_control`; cloud-phone services may separately require their
own `glogin` command, which is not persisted in task reports.

The worker uses the configured Gemini key and `google-genai`/Pillow already
available to the app. Current screen images are sent to that vision service.
Screenshots stay in RAM locally; small final reports are saved under
`data/state/android_tasks/`. It never resumes an old job automatically after
restart. Do not place passwords or other sensitive information in a task.

Execution is limited to 20 steps by default (maximum 40), and eight minutes
including approval waits. Every tap is grounded in a fresh control or image;
visual coordinates are normalized before scaling to the phone and audited
separately, even after approval. Changed screens invalidate stale actions.
Planning receives a clean screenshot plus a diagnostic coordinate-grid copy.
The independent point audit marks the exact proposed pixel with a crosshair;
it must match the requested button rather than a nearby control. Rejected
coordinates are recorded for replanning, not executed. These overlays exist
only in memory for vision analysis and never change the actual phone screen.
Image age includes the UI/foreground read: missing images or snapshots older
than 30 seconds block execution and confirmation. After every input, including
the final allowed step, an independent verifier checks a new screenshot and UI.
Success requires `state=completed`, `verified=true` and nonempty verification
evidence tied to the observed image version. Voice results include an explicit
announcement; errors are sent to the speech service with `failed=true`.
With the phone worker enabled, reply audio/text is buffered until the turn's
tool calls are known. Phone replies are released only when their transcript
matches the backend-authored status; a premature claim is discarded, with one
bounded request to re-speak the actual status. This can add response latency,
but the microphone continues streaming. Ordinary replies pass through at the
turn boundary; interruption drops buffered speech. If re-speaking fails, the
actual status remains visible rather than playing an unverified confirmation.
The worker independently checks a fresh screen before reporting completion;
media also needs a matching title, active media session and no detected ad.
If Android hides media metadata, playback remains unverified, not guessed.

Posts, messages, account changes, engagement, deletion and ambiguous controls
pause for **one-use confirmation on the Phone board**. The model tool cannot
approve itself. These guards reduce risk; visual understanding is not infallible,
so review the recipient, content and screenshot before approving. Password,
permission and unsupported screens can stop the task. Stop prevents new input
after in-flight work returns; it cannot undo an input already delivered to ADB.
No downloading, posting or sending is part of the default smoke test. A completed
test on one website does not certify every social app or every feature.

Every optional import is lazy, and every absence produces an actionable message
naming the exact `pip install` command — never an `ImportError` traceback and
never a silent workaround. The Gemini adapter even tolerates a renamed SDK
argument (`audio=` vs `media=`) so a minor version bump cannot take the
microphone offline.

---

## Testing and quality gates

```bash
pytest            # the whole suite: fast, offline, no hardware, no network
ruff check .      # lint
mypy              # type-check src/muharraqi
```

The suite runs without a real phone or network calls. Phone-worker tests replace
ADB and vision at their boundaries, including stale targets, cancellation during
planning, single-use confirmations and false playback claims. Worker integration
tests use bounded thread synchronization; engine timing uses a `FakeClock`.
`load_settings` accepts an injected `environ`, disabling `.env` discovery in tests.

| File | Tests | Covers |
| --- | --- | --- |
| `test_engine.py` | 23 | Speech→speaker, mic uplink, tool round-trip, interruption, drop→reconnect→backoff, retry-until-success, handle replay, unresumable handles ignored, rejected credential stops instead of looping, mid-stream fatal vs transient, healthy-session backoff reset, per-session tool roster, typed text delivered/refused, manual interrupt, final `stopped` state, press-to-talk clip chunked + turn closed, clip refused with no session, empty clip never sent, microphone gated while speaking, gate switchable off, mute stops the uplink |
| `test_settings.py` | 12 | Defaults, file overrides, misspelled key, unknown section, wrong type, malformed JSON, key precedence, key-in-settings.json refused, missing-key guidance, path derivation |
| `test_tools_contract.py` | 9 | Empty-schema stripping (both forms), real schemas untouched, spec validation, duplicate registration raises, string returns, ordering, shipped-slice discovery |
| `test_audio.py` | 8 | Wire formats, MIME, 50 ms slice size, frame alignment, duration round-trip, no byte lost |
| `test_dashboard.py` | 10 | Hub satisfies `Presenter`, fan-out, replay to new browsers, dead-socket eviction, command relay + echo, undeliverable command **not** echoed as success, voice clip relayed + announced, undelivered clip **not** announced as sent, unwired hub refuses |
| `test_dispatcher.py` | 6 | Success, unknown tool, raising tool, hanging tool cannot strand a turn, failure never reports success, concurrency |
| `test_architecture.py` | 5 | Inward imports per layer, stdlib-only core, single composition root, adapters satisfy ports, every module parses |
| `test_backoff.py` | 5 | Exponential growth then ceiling, exact no-jitter schedule, jitter band, reset, policy validation |
| `test_playback.py` | 4 | Chunk slicing, byte-exact reassembly, clear, silence-as-timeout |
| `test_gemini_adapter.py` | 2 | Ending a clip appends silence and never ends the audio *stream* (a session-killing regression), microphone audio carries the right wire format |
| `test_cli.py` | 3 | `--check` on an unconfigured machine, a full offline conversation, `--version` |

Ruff runs with `E,F,W,I,B,UP,SIM,RUF,BLE` at 100 columns. `BLE` (blind except)
is enabled on purpose: catching broadly is *correct* in a few places — a failing
display or log must never break the audio path — and every such case carries an
explicit `# noqa: BLE001` stating why. Mypy runs with `disallow_untyped_defs`
and `warn_unused_ignores`.

---

## Design commitments

These are enforced in code, not left to convention:

- **Honesty.** A tool that fails says so; `ToolResult.failed` is a field, never
  inferred from prose. An undeliverable dashboard command returns `503` instead
  of being echoed as though it worked. Unbuilt features return honest empties or
  `501` rather than plausible fiction. A missing dependency is reported, never
  worked around silently. `--check` reports what is actually true about the
  machine.
- **The domain stays portable.** No vendor SDK may be imported from `core/`; the
  Gemini adapter is the only module in the codebase that knows the SDK exists.
  Swapping providers means writing a sibling module, not touching the kernel.
- **A tool is one folder.** Adding a capability touches nothing else.
- **State is separate from code.** Everything mutable lives under `data/`.
- **Configuration is typed.** A misspelled setting is an error at startup, not a
  silently applied default.
- **Security is not optional.** Every dashboard route is token-guarded, the
  token is constant-time compared, and the secret never enters the shareable
  settings file.
- **Cosmetic failures stay cosmetic.** Console output is plain ASCII because
  emoji raise `UnicodeEncodeError` under the default Windows code page — turning
  a log line into a crash inside the audio path is a failure mode worth
  designing out rather than catching.
- **Testability is a design constraint.** Clock, random source, environment,
  speech backend and audio devices are all injectable, which is why the hardest
  paths in the system are covered without a network.

---

## Known gaps and roadmap

Stated plainly, because the code refuses to fake any of them:

| Gap | Current behaviour |
| --- | --- |
| Anti-self-talk stack | `/selftalk-data` returns `{"items": [], "counts": {}}` (the engine's microphone gate exists; the dashboard feed does not) |
| Local brain council | Not started; `deep_think` and `send_message` skipped by choice for now |
| Self-development verification | `self_develop`/`self_expand`/`self_heal` now delegate to Claude Code, whose brief requires the full gate (pytest, ruff, mypy) to be green before it reports; محرقي speaks Claude's own `SUMMARY:` line and restarts only after a clean spine check |

Closed since this list was written: the failure journal (`failure_report` feeds
`/failures-data`), `data/state/` (memory stores, reminders, the vault, the
browser profile all live there), and the multi-provider key pool
(`config/keys.py` discovers every Gemini/Groq key; `tools/api_pool.py` walks
Gemini keys then falls back to Groq for text work, used by `file_processor`
and `code_helper`; the vision tools rotate the same Gemini pool).

One note on the source of truth: this README describes what the code in this
folder actually does. `SYSTEM_SPECIFICATION.md`, which the project cites as its
governing document, is **not present in this directory** — if it lives
elsewhere, keep the two in sync as later steps land.
