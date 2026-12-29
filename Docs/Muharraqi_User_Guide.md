# محرقي (Muharraqi) — The Complete, Plain-Language Guide

*A guide for a real person, not a programmer. If you have never written a line of code in your life, this is written for you. Read it top to bottom once, and you'll understand everything Muharraqi can do and how to use it.*

---

## Table of contents

1. [What Muharraqi actually is](#1-what-muharraqi-actually-is)
2. [The one rule that makes him different: honesty](#2-the-one-rule-that-makes-him-different-honesty)
3. [How to turn him on](#3-how-to-turn-him-on)
4. [How to talk to him (open microphone)](#4-how-to-talk-to-him-open-microphone)
5. [The greeting when he wakes up](#5-the-greeting-when-he-wakes-up)
6. [The dashboard — his face in a web page](#6-the-dashboard--his-face-in-a-web-page)
7. [How he remembers things](#7-how-he-remembers-things)
8. [The secret keys (the `.env` file)](#8-the-secret-keys-the-env-file)
9. [**All 39 of his tools**, explained one by one](#9-all-39-of-his-tools-explained-one-by-one)
10. [The "self-improvement" tools — how he can grow himself](#10-the-self-improvement-tools--how-he-can-grow-himself)
11. [How to test everything, step by step](#11-how-to-test-everything-step-by-step)
12. [When something goes wrong](#12-when-something-goes-wrong)
13. [One-page cheat sheet](#13-one-page-cheat-sheet)

---

## 1. What Muharraqi actually is

Muharraqi (محرقي) is a **voice assistant** — like Siri or Alexa, but he lives on **your own computer**, he speaks **Bahraini Arabic** (and English), and he can actually *do things* on the machine, not just answer trivia.

Think of him as a very capable personal butler who:

- **Hears you** through the microphone and **talks back** out loud.
- **Sees your screen** when you ask him to.
- **Controls the computer** — opens apps, changes the volume, manages files, searches the web, watches videos for you, and much more.
- **Remembers** things you tell him, even after you turn the computer off and on again.
- Can even **improve his own abilities** when you ask him to (more on that later — it's the impressive part).

His owner is **Ahmed**. He is built to serve Ahmed first, in a warm, slightly witty, "Jarvis from Iron Man" style.

**How he works, in one sentence:** you speak → your voice goes to Google's Gemini "live" service, which understands you and decides what to do → if a real action is needed, Muharraqi runs one of his **tools** on your computer → he speaks the result back to you. All of this happens in a couple of seconds.

You don't need to know any of the technical machinery to use him. You just talk.

---

## 2. The one rule that makes him different: honesty

This is the most important thing to understand, and it's a rule the whole system is built around:

> **Muharraqi never pretends. He never claims he did something he didn't actually do.**

A lot of AI assistants will happily *say* "Done!" even when nothing happened behind the scenes. Muharraqi is built the opposite way. If a tool actually ran and actually succeeded, he tells you. If it failed, he tells you it failed and why. If he doesn't have a way to do what you asked, he says "that's not built yet" instead of faking it.

Every failure is even written down in a private list (his "failure ledger") so nothing is silently lost. You can ask him "what failed?" any time.

Why this matters to you: **you can trust what he says.** When Muharraqi says the volume is at 30, it's really at 30. When he says the file was saved, it was really saved.

---

## 3. How to turn him on

Muharraqi runs from the **terminal** (the black text window on the computer). Don't worry — you only type one short word.

### The three ways to start him

Open the terminal in the project folder and type one of these:

| You type | What happens | When to use it |
| --- | --- | --- |
| `muharraqi` | Starts him for real — microphone, voice, everything. | Normal daily use. |
| `muharraqi --dashboard` | Same as above, **plus** opens his visual dashboard in your web browser automatically. | When you want to *see* the conversation and controls, not just hear him. |
| `muharraqi --check` | Doesn't start him — just prints a health report ("am I set up correctly?"). | The very first time, to confirm everything is installed. |
| `muharraqi --offline` | Runs a pretend, self-contained demo with no internet and no microphone. | To prove the system works even without a key or a mic. |

### The very first time: run the check

Type:

```
muharraqi --check
```

He will print a tidy report telling you:

- Where his memory and settings live on disk,
- Which voice he'll use,
- **How many tools he has** (should say **39**),
- Whether his **API key is present** (the secret key that lets him think — see [section 8](#8-the-secret-keys-the-env-file)),
- Whether the **speech** and **audio** parts are installed.

If it ends with **"Ready to run: muharraqi"**, you're good. If it says something is missing, it tells you exactly what — no guessing.

---

## 4. How to talk to him (open microphone)

By default, Muharraqi now uses a **continuous open microphone**:

> **Start him and speak normally — there is no keyboard button to hold.**

- Speak whenever you want; he listens continuously while the session is running.
- You can speak while he is answering. Your voice interrupts the current reply so the conversation feels natural.
- Use headphones or acoustic echo cancellation when possible, so his speaker output is not mistaken for your voice.
- The dashboard mute button still closes the microphone whenever you want privacy.

Push-to-talk is still available as an optional privacy mode. Set
`push_to_talk.enabled` to `true` in `data/config/settings.json`; the old
hold-`Ctrl`+`Alt` behaviour then returns.

---

## 5. The greeting when he wakes up

When you start Muharraqi, he **greets you first** — you don't have to speak first. He'll say something warm and short in Bahraini Arabic, like *"Welcome, Mr. Ahmed — how are you? How can I help you today?"*, fitting the time of day.

That's **all** the greeting does now — it's a pure hello. He won't start reminding you of old tasks or unfinished business at the door; he waits for you to bring things up. (This was a deliberate change: earlier he used to say "let's continue working on…" at launch, which felt pushy.)

---

## 6. The dashboard — his face in a web page

If you start him with `muharraqi --dashboard`, a web page opens in your browser showing his "face" and the live conversation. It's optional — he works fine with voice alone — but it's nice to *see* what's happening.

### Getting in

When the dashboard starts, the terminal prints a **web link with a secret key** in it, like:

```
http://127.0.0.1:8765/dash?key=XXXXXXXX
```

That key is the password. **Every page needs it.** Anyone without the key just gets locked out — so your dashboard isn't open to everyone on your Wi-Fi. Once you open the page once with the key, a small cookie remembers it, and you can move between all the screens freely.

### What you can do on the main page

- **Watch the conversation** — your words and his words appear as chat bubbles. As he speaks, his reply **fills in word by word in a single growing bubble** (not a new line per word). Yours does the same while you talk.
- **Type instead of talking** — there's a text box; type a command and press enter, and he responds exactly as if you'd spoken it.
- **🎤 button** — record a voice message from the browser (tap to start, tap to send). Useful if the computer running Muharraqi has no microphone but your phone does.
- **🔇 Mute** and **interrupt** buttons.

### The extra screens (the ☰ menu)

There's a little **☰ menu button** on every page that jumps between a whole set of visual screens, each showing real information about Muharraqi:

| Screen | What it shows |
| --- | --- |
| **Dashboard** | The main chat + mic + thinking panel. |
| **Hub** | Everything at once — chat, his activity, his skills, failures. |
| **Live** | His live "mind" and any background work happening. |
| **Answer** | His latest answer, big and fullscreen. |
| **Core / Neural / Mesh** | Animated visual "faces" that react as he speaks. |
| **Graph** | His knowledge as a connected map — his tools, saved facts, and notes. |
| **Network** | His actual program files drawn as a growing neural network. |
| **Mind** | A 3D "brain" visualization. |
| **Terminals** | Any long-running background jobs he's managing. |
| **Vault** | Everything he has *learned* and the lessons he's kept. |
| **Radar** | A spatial-radar HUD. *(Honest note: the radar service isn't built in this version, so this screen truthfully says so and shows nothing invented.)* |

These screens were carried over from an earlier version of the project and reconnected to Muharraqi's **real** data — so what you see is genuinely his, not a mock-up.

---

## 7. How he remembers things

Muharraqi has a memory that **survives restarts** — turn the computer off and on, and he still remembers. His memory has a few layers, but you don't manage them; he does. In plain terms:

- **Facts** — things you tell him about yourself: your name, preferences, projects, standing instructions ("always do X"). He saves these *silently* — he won't announce "I saved that," he just remembers.
- **The conversation journal** — a running record of what was said, so a chat tomorrow continues today's instead of starting from zero.
- **Episodes** — short summaries of past sessions, so he remembers the gist of what you worked on.
- **The dialect book** — Bahraini words, phrases, and jokes you teach him, so he sounds more like home over time.
- **The vault (second mind)** — bigger pieces of knowledge you ask him to keep (notes, an article, an explanation) that he can search later.

You can always ask **"what do you know about ___?"** or **"what do you remember?"** and he'll search all of it.

---

## 8. The secret keys (the `.env` file)

To *think*, Muharraqi needs permission to use online AI services. Those permissions are **secret keys**, kept in a hidden file called **`.env`** in the project folder.

**What you need to know as a non-technical user:**

- These keys are like passwords. **Never share them, never post them anywhere.**
- They live only in `.env`, which is deliberately kept out of any code sharing — it is never uploaded or committed.
- The keys currently used:
  - **Gemini** (from Google) — his main brain for voice and thinking.
  - **Groq** — a backup brain, used automatically if Gemini is busy.
  - **OpenAI** — used only by the "computer use" tool (the one that operates the screen by sight).
  - **Tavily** — an optional extra for web search.

If a key is missing or wrong, Muharraqi won't pretend — he'll tell you plainly which key is needed. You don't manage these day to day; they're set once.

---

## 9. All 39 of his tools, explained one by one

A **tool** is a specific real-world action Muharraqi can perform. You never call a tool by name — you just talk naturally, and he picks the right one. Below, every tool is grouped by what it's *for*, and for each one you get:

- **What it does** — in plain words.
- **Just say** — an example of what you'd actually say to trigger it.
- **How to check it worked** — how you, personally, can confirm it really happened.

---

### 🗣️ Group A — Answering questions & understanding media (6 tools)

#### `weather`
**What it does:** Tells you the current weather for a city — temperature, condition, humidity, wind. If you don't name a city, it uses your home city, Muharraq.
**Just say:** *"What's the weather like?"* or *"شلون الجو في دبي؟"*
**How to check:** Compare his answer to a weather app on your phone — they should match.

#### `web_search`
**What it does:** Searches the internet for current facts, events, prices — anything he isn't sure of. He'd rather look it up than guess.
**Just say:** *"Search the web for the price of an iPhone 16"* or *"What's the latest news about the Bahrain Grand Prix?"*
**How to check:** He speaks real, current findings. Ask about something that changes often (a price, today's news) — a made-up answer couldn't get that right.

#### `video_understand`
**What it does:** Actually *watches* a video and answers questions about it — what happens, what's said, what's shown. Works with a video file on your computer, a **YouTube link**, or a link from **TikTok / Instagram / X** (it downloads those first, then watches). Also reads still images.
**Just say:** *"Summarize this video: [paste a YouTube link]"* or *"What happens in this clip on my desktop?"*
**How to check:** Ask about a video you've seen yourself, then confirm his summary matches what really happens in it.

#### `youtube_video`
**What it does:** Controls YouTube — plays a video (by search phrase or link), searches, or opens trending.
**Just say:** *"Play Fairuz on YouTube"* or *"Find cooking videos on YouTube."*
**How to check:** YouTube opens and the right video plays.

#### `file_processor`
**What it does:** Reads a **document** on your computer and answers questions about it — PDFs, Word files, Excel sheets, plain text, code files.
**Just say:** *"Read the PDF on my desktop and tell me the main points"* or *"What does this report say about sales?"*
**How to check:** Ask about a document you've read yourself and see if his answer is accurate.

#### `second_mind`
**What it does:** His personal **knowledge vault**. You can tell him to *remember* a whole piece of knowledge (a note, an explanation, an article), and later ask him to *recall* it. Works in Arabic and English.
**Just say:** *"Remember this: our Wi-Fi password is stored in the blue folder"* … then later … *"What did I tell you about the Wi-Fi password?"*
**How to check:** Store something, restart Muharraqi, then ask him to recall it — it should still be there.

---

### 💻 Group B — Controlling your computer and Android phone (13 tools)

#### `open_app`
**What it does:** Opens any installed program by name — Notepad, Chrome, Word, Calculator, VS Code, Settings, anything.
**Just say:** *"Open Notepad"* or *"Launch Chrome."*
**How to check:** The program window appears.

#### `open_web`
**What it does:** Opens a web page or a web search in your normal browser.
**Just say:** *"Open YouTube"* or *"Search Google for hotels in Manama."*
**How to check:** Your browser opens to the right page.

#### `computer_control`
**What it does:** "Blind hands" — types text, presses hotkeys (like Ctrl+S), presses a key, clicks where the mouse already is, or scrolls. It doesn't *look* at the screen; it just acts.
**Just say:** *"Type 'Dear Ahmed' into this window"* or *"Press Ctrl+S to save."*
**How to check:** Watch the text appear or the shortcut happen in whatever window is in front.

#### `android_control`
**What it does:** Sets up USB/wireless ADB and provides read-only diagnostics: connection state, real installed apps, UI text, screenshots and playback state. Direct input is disabled in this tool; every interaction goes through the image-aware `android_task` worker.
**Before first use:** For USB, enable Developer options and USB debugging, connect the phone, unlock it, and approve this computer. For Android 11+ wireless control, open Wireless debugging on the phone and ask Muharraqi to pair using the displayed address and six-digit code, then give him the separate connection address. Android Studio's Platform-Tools are detected automatically.
**Just say:** *"Check the Android phone"*, *"Press Home on my phone"*, *"Open YouTube on Android"*, *"Play this song on YouTube on my phone"*, or *"Take a screenshot of the phone."*
**How to check:** Start with *"Check the Android phone."* It should report the real device serial and model, or tell you exactly what approval is missing.
**Screen-aware control:** Every phone input now requires a current screenshot and available UI elements through `android_task`. Text-only reads cannot bypass that route. Missing or old images block input. A new image is independently checked after each action; a tap is not success.
**Share and Skip:** Say *"اضغط مشاركة"* or *"اضغط اسكيب"*. The worker inspects both icons and labels; Skip needs no song title. Share may require one-step approval in Phone. Opening its menu never authorizes sending to a recipient. This is bounded control during the request, not a permanent background monitor.

#### `android_task`
**What it does:** Runs a complete, bounded phone task by reading the actual app, screen controls and screenshot, performing one step, and checking the next screen. It uses the existing Gemini vision service, so current screen images are sent to that service. Installed apps are discovered from the phone; supported social names are discovery hints, not a claim that every feature has been tested.
**Just say:** *"On my phone, find this song on YouTube and play it"* or *"Browse Instagram on the phone without posting anything."*
**Voice first:** Run `py -3.13 -m muharraqi.app.phone` to open the main dashboard with the microphone and phone worker in the same session. Speak your phone request directly; do not type it into the board. The default microphone remains open while the task runs, and results or approval requests come back by voice. Say "stop the phone task" to cancel.
**Phone board:** Open **Phone** from the main dashboard. It shows microphone status, what Muharraqi heard/said, the latest phone screen and log, one-step approvals and Stop. Typed commands are optional diagnostics. Only `--dashboard-only` starts the silent board without a microphone.
**Safety and limits:** Sending, posting, deletion, account changes and ambiguous controls require one-step approval on the board. Review the recipient and content first. The assistant cannot approve itself. Login/password and permission screens may need you. No apps are downloaded automatically. Arabic typing needs a compatible already-installed keyboard; browser searches can use encoded URLs instead.
**How to check:** A new job is only **started**, not finished. Success requires **completed**, **verified=true**, and evidence tied to the latest observed image. The screen read must be under 30 seconds old, including time spent reading UI elements. Playback needs the requested title and active playback, not an ad or a tapped thumbnail. The worker stops after its step/time budget; Stop cannot undo actions already sent. Reports stay local; screenshots remain in memory. Website tests do not certify absent native apps.

#### `computer_use` ⭐ *(the impressive one)*
**What it does:** "Sighted hands" — this one **looks at your screen** and does a *whole task* on its own: it screenshots the screen, an OpenAI vision model decides where to click and what to type, it acts, screenshots again, and repeats until the job is done. For **desktop apps only** (websites go to `browser_control`).
**It talks while it works:** it answers immediately ("I'm taking control now to…"), narrates what it's doing as it goes, and announces the result at the end — so you're never left in silence.
**Safety:** the real mouse moves. **You can stop it any time by flinging the mouse into a corner of the screen.** It also stops and asks if the service flags anything risky.
**Just say:** *"Open Notepad and write a shopping list, then save it to the desktop."*
**How to check:** Watch the mouse and keyboard do the task by themselves, and check the final result (e.g., the saved file).

#### `computer_settings`
**What it does:** Changes system settings — volume, brightness (0–100), turns Wi-Fi on/off, or locks the screen.
**Just say:** *"Set the volume to 30"* or *"خفّض الإضاءة"* or *"Lock my screen."*
**How to check:** The volume/brightness slider really moves, or the screen locks.

#### `manage_monitor`
**What it does:** Controls the **displays** — puts the screens to sleep (computer keeps running), wakes them, sets brightness on a specific monitor, or lists your monitors.
**Just say:** *"Turn off the screen"* or *"Set the second monitor to 50% brightness."*
**How to check:** The screen goes dark (and wakes when you ask), or brightness changes.

#### `screen_process`
**What it does:** Takes a **screenshot** and, if you ask a question, *looks* at the screen to answer it — read an error message, describe a window, say what you're looking at.
**Just say:** *"Take a screenshot"* or *"What's the error on my screen?"*
**How to check:** He describes what's genuinely on your screen right now.

#### `terminal`
**What it does:** Runs a single command-line instruction (for developer tasks — git, pip, opening VS Code, etc.). Clearly dangerous commands (formatting a disk, mass-deleting, shutdown) are **refused** for safety.
**Just say:** *"Open this folder in VS Code."*
**How to check:** The action happens; dangerous commands are politely refused with a note to run them yourself.

#### `multi_terminal`
**What it does:** Runs **long-running** background jobs (like a build or a server), keeps them running, and lets you check their output later.
**Just say:** *"Start the build in the background"* … later … *"How's the build going?"*
**How to check:** Ask for its status; it reports whether it's still running and what it printed.

#### `browser_control`
**What it does:** Drives a **real, visible browser window** step by step — opens a site, reads the page aloud, clicks a link by its visible text, fills in a field, searches. The browser stays open between steps so he can chain them.
**Just say:** *"Search eBay for laptops and read me the first results"* or *"Open the news and read the headlines."*
**How to check:** A browser window opens and visibly does what you asked.

#### `file_controller`
**What it does:** Manages files and folders — list a folder, read/write a text file, create a folder, delete, move, copy, rename. **Deleting or overwriting requires confirmation** — he'll describe what *would* happen and wait for you to say yes.
**Just say:** *"List what's on my desktop"* or *"Create a folder called Invoices."*
**How to check:** Open the folder yourself and see the change. For deletes, notice he asks before doing anything destructive.

#### `code_helper`
**What it does:** Works with code files — **writes** a new small program from your description (saved to the Desktop by default, never overwriting anything), **explains** what a code file does, or **fixes** a bug by writing a corrected copy *next to* the original (never touching your original).
**Just say:** *"Write me a script that renames all my photos by date."*
**How to check:** The new file appears; your originals are untouched.

---

### 🧠 Group C — Memory & knowing himself (5 tools)

#### `save_memory`
**What it does:** Saves a fact to long-term memory so it survives restarts — your preferences, names, projects, standing instructions, or a Bahraini word you taught him. He does this **silently**.
**Just say:** *"Remember that I prefer my reminders in Arabic."*
**How to check:** Restart him and confirm he still knows it (ask "what do you know about my reminders?").

#### `memory_status`
**What it does:** Searches or summarizes **all** his memory layers at once.
**Just say:** *"What do you remember about me?"* or *"What do you know about the invoices project?"*
**How to check:** He recalls things you actually told him earlier.

#### `self_query`
**What it does:** Answers questions **about himself** from his live, current state — "what can you do?" lists his real tools; naming a tool explains how it works.
**Just say:** *"What can you do?"* or *"How does the reminder tool work?"*
**How to check:** He lists real capabilities (it should reflect all 39 tools).

#### `capability_catalog`
**What it does:** Lists everything he has **learned at runtime** (from the "learn a skill" tools below), marking each as runnable or knowledge-only.
**Just say:** *"What have you learned so far?"*
**How to check:** After you teach him something new (see Group F), it appears here.

#### `feature_hub`
**What it does:** The master index of everything he has — built-in tools, integrated features, learned skills, and anything installed that's **waiting for a restart** to become active.
**Just say:** *"What features do you have?"* or *"Is that new tool live yet?"*
**How to check:** After adding something new, it shows as "pending" until you restart, then "live."

---

### ⏰ Group D — Reminders & fun (3 tools)

#### `reminder`
**What it does:** Sets a **spoken** reminder that fires at a time you choose — and it **survives restarts** (saved to disk), up to 30 days ahead.
**Just say:** *"Remind me to call the bank in 20 minutes"* or *"Remind me at 6 PM to leave."*
**How to check:** Set one for 1 minute from now and wait — he'll speak it aloud when the time comes. Ask "what reminders do I have?" to hear the pending list.

#### `coin_flip`
**What it does:** Flips a genuinely random coin — heads or tails.
**Just say:** *"Flip a coin."*
**How to check:** Do it several times; you'll get a fair mix of heads and tails.

#### `dice_roll`
**What it does:** Rolls a fair six-sided die (1–6).
**Just say:** *"Roll a dice."*
**How to check:** Roll several times; you'll get different numbers 1–6.

---

### 🩺 Group E — Health & honesty (3 tools)

#### `system_status`
**What it does:** Reports the computer's health — CPU load, memory use, free disk space, operating system.
**Just say:** *"How's the computer doing?"*
**How to check:** Compare to the Windows Task Manager — the numbers should line up.

#### `mic_check`
**What it does:** Diagnoses the microphone — lists input devices, names the default, and captures a short sample to say whether it's getting real sound or silence.
**Just say:** *"Can you hear me? Check the microphone."*
**How to check:** It correctly reports whether your mic is working.

#### `failure_report`
**What it does:** His honesty ledger. Every time a command *can't* be fulfilled, it's recorded here so nothing is silently lost. You can read them back.
**Just say:** *"What failed recently?"* or *"شنو ما اشتغل؟"*
**How to check:** Ask him to do something impossible, then ask "what failed?" — it'll be listed with the reason.

---

### 🎓 Group F — Learning brand-new skills (3 tools)

#### `learn_capability`
**What it does:** Learns a technique from a **web link** (a video or article) and keeps it as a named skill — a description, ordered steps, and (only when it's truly automatable) a runnable version. He's honest about which kind he saved.
**Just say:** *"Learn how to do this from [link] and call it 'ping-test'."*
**How to check:** Afterward, ask "what have you learned?" — the new skill appears in the catalog.

#### `capability_run`
**What it does:** Runs a skill he learned earlier (by name). Runnable ones actually execute; knowledge-only ones are recited step by step.
**Just say:** *"Run the ping-test skill."*
**How to check:** He performs it and reports the real result.

#### `skill_installer`
**What it does:** Installs a **skill bundle** (a special zip file) as a new capability. Everything is checked before install — broken bundles are refused whole, so nothing half-broken gets in.
**Just say:** *"Install the skill at this path."*
**How to check:** After installing, it appears in the capability catalog and can be run.

---

### 🛠️ Group G — Self-improvement (5 tools) — *see the next section for the full story*

These are the advanced tools that let Muharraqi **change and grow himself**. They deserve their own section because they work differently from everything above.

- `self_develop` — build a brand-new tool for himself.
- `self_expand` — absorb a project from the internet as a new tool.
- `self_heal` — find and fix his own faults.
- `self_edit` — carefully edit his own code.
- `restart_self` — restart to apply changes.

---

## 10. The self-improvement tools — how he can grow himself

This is the part that makes Muharraqi genuinely special, so here's the plain-English version of how it works.

When you ask Muharraqi to **add a new ability to himself**, he doesn't try to write the code blindly in the moment. Instead, he does something clever and safe:

> He **opens a real terminal window on your computer, launches "Claude Code" (a professional AI programmer), and hands it the job** — build the new tool, test it, and report back. You can literally watch the programmer working in the window.

When the AI programmer finishes, it writes a one-line summary. Muharraqi **reads that summary out loud to you**, and then — only if everything is healthy — **restarts himself** to switch the new ability on. If the new code is broken in a way that would stop him from starting, a safety guard **refuses to restart**, so he can never accidentally "brick" himself.

Here's each tool in that family:

#### `self_develop` — "Build yourself a new tool"
**What it does:** Delegates to the AI programmer to build a **new tool**, improve an existing one, or pursue any development goal — with tests. Before building a new tool, it **first checks whether that tool already exists** and tells you either way (it won't build a duplicate unless you insist). He answers you right away; the outcome is spoken when the programmer finishes, and he restarts automatically to apply it.
**Just say:** *"Develop a tool for yourself that tells me jokes."*
**How to check:** A terminal opens, you see the programmer working, he speaks the result, and after the restart the new ability is available (ask "what can you do?").

#### `self_expand` — "Absorb this project from the internet"
**What it does:** Takes a **GitHub project link**, downloads it, and has the AI programmer integrate it as a new tool, with tests, then restarts.
**⚠️ Important safety warning** (Muharraqi will tell you this too): this **runs someone else's code on your machine.** Only ever do this with a project **you** name and trust. He will never do it to a random project on his own.
**Just say:** *"Integrate this GitHub repo into yourself: [link]"* — and confirm you trust it.
**How to check:** The new feature appears as a tool after the restart.

#### `self_heal` — "Fix your own problems"
**What it does:** Detects and repairs his own faults. **Scan** lists recent errors instantly. **Check** runs his full test suite in the background and, if anything's broken, opens the AI programmer to fix it, then restarts. A problem that's already been "healed" twice is **refused** — because if it keeps coming back, the fix isn't holding and a human should look.
**Just say:** *"Check yourself for problems and fix anything broken."*
**How to check:** He reports what he found; if he fixed something, he speaks the summary and restarts.

#### `self_edit` — "Edit your own code, safely"
**What it does:** Makes a careful edit to his own code with a safety net — every change is **backed up, checked that it still makes sense, and automatically undone if it breaks anything.** Secrets are refused; only his own project files can be touched.
**Just say:** *(This is an advanced/rarely-needed one; usually `self_develop` is the friendlier choice.)*
**How to check:** If a change would break him, it's rolled back automatically — he stays working.

#### `restart_self` — "Restart to apply changes"
**What it does:** Relaunches Muharraqi so new tools and code changes take effect. A **spine guard** refuses to restart if any of his files are broken — so a restart can never leave him unable to start. He **never restarts without you asking or agreeing.**
**Just say:** *"Restart yourself."*
**How to check:** He confirms he's back and, if a change was pending, that it's now applied.

**The bottom line for you:** you can ask Muharraqi to grow, and the whole process is visible, tested, and safe. If he can't do something safely, he says so rather than risking himself.

---

## 11. How to test everything, step by step

Here's a gentle testing tour a non-technical person can do in about 15 minutes. Do them in order.

**Step 0 — Health check.**
Type `muharraqi --check`. Confirm it says **39 tools**, **API key present**, and ends with **"Ready to run."**

**Step 1 — Wake him up.**
Type `muharraqi --dashboard`. He should **greet you** by voice, and the dashboard should open in your browser. Open it with the printed link if it doesn't open by itself.

**Step 2 — Have a simple chat.**
Hold `Ctrl`+`Alt` and say *"How are you?"* Let go. He should reply warmly. Watch the dashboard — his reply should **fill in as one growing bubble**, not word-by-word lines.

**Step 3 — A harmless real action.**
Say *"What's the weather?"* then *"How's the computer doing?"* then *"Flip a coin."* Each should give a real answer.

**Step 4 — Something you can verify with your own eyes.**
Say *"Set the volume to 20."* Look at the volume slider — it should really be at 20. Then *"Open Notepad."* — Notepad should open.

**Step 5 — Memory.**
Say *"Remember that my favorite color is green."* Then close Muharraqi (`Ctrl`+`C` in the terminal) and start him again. Say *"What's my favorite color?"* — he should remember **green**.

**Step 6 — A reminder.**
Say *"Remind me in one minute to stretch."* Wait a minute — he should **speak** the reminder aloud on his own.

**Step 7 — The honesty ledger.**
Ask him for something he can't do, then say *"What failed?"* — he should list it honestly instead of pretending.

**Step 8 (optional, advanced) — Watch him grow.**
Say *"Develop a tool for yourself that rolls a dice"* (or any small idea). A terminal window opens with the AI programmer working. When it's done, he speaks the result and restarts. Afterward, say *"What can you do?"* to see the new ability.

**Step 9 (optional) — The sighted operator.**
Say *"Open Notepad and type 'hello world', then save it to the desktop."* Watch the mouse and keyboard move by themselves (`computer_use`). Remember: you can stop it any time by flinging the mouse into a screen corner.

---

## 12. When something goes wrong

Muharraqi is built to tell you the truth about problems, but here are common situations and what they mean:

- **"No API key" / "the model was not found"** → a secret key in `.env` is missing, wrong, or the AI service renamed something. He'll say exactly which. This is a setup issue, not a Muharraqi bug.
- **He can't hear you** → say *"check the microphone."* He'll diagnose it. In the default mode no key is required; check that the dashboard mute button is off and Windows has granted microphone permission.
- **"Port 8765 is already in use"** → another copy of Muharraqi is still running. Close the old one first.
- **A tool says "not built yet"** → that's honesty, not a failure. He genuinely doesn't have that ability.
- **The `computer_use` operator says the model isn't available** → OpenAI occasionally renames or gates that specific model; he'll tell you plainly. His key still works for everything else.
- **He seems to "forget" mid-sentence or a session drops** → the connection reconnects automatically; his memory (the journal) means the next session continues where he left off.

You can always just **ask him**: *"What failed recently?"* and he'll read back the honest record.

---

## 13. One-page cheat sheet

**Start him:** `muharraqi` (voice) · `muharraqi --dashboard` (voice + web page) · `muharraqi --check` (health) · `muharraqi --offline` (demo)

**Talk to him:** speak naturally; the microphone is open and no keyboard button is required. (Or type in the dashboard box.)

**He greets you first** when he wakes up.

**Stop the `computer_use` robot hands:** fling the mouse into a screen corner.

**Ask him about himself:** *"What can you do?"* · *"What have you learned?"* · *"What do you remember?"* · *"What failed?"*

**39 tools, by what you'd say:**

| You want to… | Just say something like… |
| --- | --- |
| Know the weather | "What's the weather?" |
| Look something up | "Search the web for…" |
| Understand a video | "Summarize this video: [link]" |
| Play something on YouTube | "Play … on YouTube" |
| Read a document | "Read this PDF and summarize it" |
| Store/recall knowledge | "Remember this…" / "What did I tell you about…?" |
| Open an app | "Open Notepad" |
| Open a website | "Open YouTube" |
| Type / press keys | "Type 'hello'" / "Press Ctrl+S" |
| Control an Android phone | "Press Home on my phone" / "Play this song on YouTube on my phone" |
| Do a whole desktop task by sight | "Open Notepad and write a note, then save it" |
| Change volume/brightness/Wi-Fi/lock | "Set volume to 30" / "Lock my screen" |
| Sleep or wake the screens | "Turn off the screen" |
| Screenshot / read the screen | "What's on my screen?" |
| Run a command / a background job | "Open this folder in VS Code" |
| Browse a website step by step | "Search eBay for laptops and read the results" |
| Manage files | "List my desktop" / "Create a folder called…" |
| Write/explain/fix code | "Write a script that…" |
| Remember a fact about you | "Remember that I prefer…" |
| Set a spoken reminder | "Remind me in 20 minutes to…" |
| Flip a coin / roll a dice | "Flip a coin" / "Roll a dice" |
| Check the computer's health | "How's the computer doing?" |
| Check the microphone | "Can you hear me?" |
| Learn a new skill from a link | "Learn this from [link]" |
| Grow a new ability | "Develop a tool for yourself that…" |
| Absorb a GitHub project (trusted!) | "Integrate this repo: [link]" |
| Fix his own problems | "Check yourself and fix anything broken" |
| Restart to apply changes | "Restart yourself" |

---

*That's the whole system. You don't need to memorize any of it — just talk to Muharraqi naturally, and he'll pick the right tool. When in doubt, ask him: "What can you do?"*
