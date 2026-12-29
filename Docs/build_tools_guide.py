"""Build Docs/Muharraqi_Tools_Guide.docx - every tool, how to use it, how to test it.

Descriptions and arguments are pulled LIVE from the registry so the guide
matches the code; the spoken examples, test steps and expectations are the
human layer written around them.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt, RGBColor

from muharraqi.tools.registry import default_registry

OUT = Path(r"E:\SpeedLine\Muharraqi\Docs\Muharraqi_Tools_Guide.docx")

failures = default_registry.discover()
assert not failures, failures
SPECS = {spec.name: spec for spec in default_registry.specs()}

# ── the human layer: what to say, how to test, what a pass looks like ─────────

G = {
# ───────────── WAVE 1 ─────────────
"system_status": dict(wave=1, say=[
    "How is the computer doing?", "شلون حال الجهاز؟ / شلون الأداء؟"],
  test=["Ask how the machine is doing."],
  passes="One spoken sentence with CPU load, memory, free disk and the OS.",
  fail="Without psutil he still answers (OS + core count) and says the rest is unavailable - never invented numbers.",
  needs="Optional: pip install -e .[telemetry] for real CPU/memory."),
"open_web": dict(wave=1, say=[
    "Open github.com", "Search the web for cheap flights to Dubai",
    "افتح لي قوقل / دوّر لي في المتصفح عن ..."],
  test=["Say 'open github.com' - your default browser opens the page.",
        "Say 'search for karak recipe' - a search results page opens."],
  passes="The page or search opens in your default browser and he confirms it.",
  fail="A nonsense URL gets 'could not open' - not a pretend success.",
  needs="Nothing."),
"open_app": dict(wave=1, say=[
    "Open Notepad", "Open the calculator", "Launch VS Code",
    "افتح النوتباد / افتح الآلة الحاسبة / شغّل كروم"],
  test=["Say 'open notepad' - Notepad appears.",
        "Say 'open calculator' - Calculator appears.",
        "Say 'open zzzz' (nothing called that) - he says he could not find it."],
  passes="The app window appears within a second or two.",
  fail="Unknown app → 'I could not find an application called ...'.",
  needs="Nothing (Windows Start-Menu search is used for unknown names)."),
"weather": dict(wave=1, say=[
    "What's the weather like?", "Weather in Manama", "How hot is it outside?",
    "شلون الجو اليوم؟ / كم الحرارة برا؟"],
  test=["Ask about the weather with no city - you get Muharraq.",
        "Ask 'weather in London' - you get London."],
  passes="Temperature, condition, humidity and wind, spoken naturally.",
  fail="No internet → 'the weather service could not be reached'.",
  needs="Internet. No key (Open-Meteo)."),
"reminder": dict(wave=1, say=[
    "Remind me in 2 minutes to drink water", "Remind me at 19:30 to call Ali",
    "What reminders do I have?", "ذكرني بعد دقيقتين أشرب ماي / شنو عندي تذكيرات؟"],
  test=["Set a 1-minute reminder. Keep talking about anything else.",
        "After a minute he SPEAKS the reminder on his own.",
        "Set a reminder for 5 minutes, close Muharraqi, start him again - it still fires (persisted).",
        "Say 'list my reminders'."],
  passes="He interrupts himself with the reminder text at the right time, even after a restart.",
  fail="A time more than 30 days away is refused with the reason.",
  needs="Nothing. Stored in data/state/reminders.json."),
"mic_check": dict(wave=1, say=[
    "Can you hear me? Check the microphone", "Which mic are you using?",
    "تسمعني؟ افحص المايك"],
  test=["Ask him to check the microphone while you say something."],
  passes="He names the input devices, the default one, and says whether he heard signal or silence.",
  fail="No audio library → says the check is unavailable and names the install.",
  needs="pip install -e .[live] (sounddevice)."),
"failure_report": dict(wave=1, say=[
    "What failed today?", "Why didn't that work?", "شنو ما اشتغل؟ / ماذا فشل؟"],
  test=["First make something fail on purpose (e.g. 'open zzzz').",
        "Then ask 'what failed?'."],
  passes="He reads back the recent failures with their reasons. The dashboard's failure panel shows the same.",
  fail="Nothing failed yet → 'no failures recorded' - he never invents entries.",
  needs="Nothing. He records failures himself (action='record') when a command cannot be done."),
"save_memory": dict(wave=1, say=[
    "Remember that I take my coffee black", "My brother's name is Khalid",
    "تذكر إني أحب القهوة سادة", "Teach dialect: «يبّه» means an exclamation of surprise"],
  test=["Tell him a preference. He should NOT announce that he saved it (silent by design).",
        "Restart Muharraqi, then ask 'what do you know about my coffee?'.",
        "Teach him a Bahraini word - later use it and see he understands."],
  passes="After a restart he still knows the fact. Dialect words show up in his own speech.",
  fail="—",
  needs="Nothing. Stored in data/state/memory.json and dialect.md."),
"memory_status": dict(wave=1, say=[
    "What do you know about me?", "What do you remember about the router?",
    "How much do you remember?", "شنو تعرف عني؟ / شنو تتذكر عن ...؟"],
  test=["Ask 'what do you know about me?' after saving a few facts.",
        "Ask about something never mentioned."],
  passes="Hits from facts, journal, episodes and dialect - each named by layer.",
  fail="Unknown topic → 'nothing about that in memory' - not a guess.",
  needs="Nothing."),

# ───────────── WAVE 2 ─────────────
"web_search": dict(wave=2, say=[
    "What is the gold price today?", "Latest news about Bahrain",
    "دوّر لي سعر الذهب اليوم / شنو آخر الأخبار عن البحرين؟"],
  test=["Ask a question that needs today's information.",
        "Ask for 'latest news about ...' (news mode)."],
  passes="Fresh facts spoken in his own words - Tavily first, Gemini grounding as fallback.",
  fail="No search key and no Gemini key → 'web search is not configured... I will not invent results'.",
  needs="TAVILY_API_KEY (primary) or GEMINI_API_KEY (fallback) in .env."),
"terminal": dict(wave=2, say=[
    "Run git status", "Run pip list", "Open this folder in VS Code",
    "شغّل الأمر git status"],
  test=["Say 'run pip list' - he reads the (truncated) output.",
        "Say 'format drive C' - he REFUSES and tells you to do it yourself."],
  passes="Real command output, truncated for speech.",
  fail="Destructive commands (format, recursive delete, shutdown) are refused with the reason.",
  needs="Nothing."),
"file_controller": dict(wave=2, say=[
    "List the files on my desktop", "Create a folder called test on the desktop",
    "Read the file notes.txt", "Delete test.txt", "اعرض ملفات سطح المكتب / سوّ لي مجلد اسمه test"],
  test=["Say 'list my desktop'.",
        "Say 'create a folder called muh_test on the desktop' - it appears.",
        "Say 'delete the folder muh_test' - he first says what WOULD happen and asks; only after you confirm does he delete."],
  passes="Listing is real; create works; delete/overwrite happen only after your confirmation.",
  fail="Missing path → 'there is no file at ...'.",
  needs="Nothing."),
"computer_settings": dict(wave=2, say=[
    "Volume to 30", "Set brightness to 70", "Turn off the Wi-Fi", "Lock my screen",
    "خفّض الصوت إلى 30 / خفّض الإضاءة / اقفل الشاشة"],
  test=["Say 'volume to 30' - watch the Windows volume slider move.",
        "Say 'brightness to 100'.",
        "Say 'lock my screen' - Windows locks (log back in)."],
  passes="The real setting changes and he confirms with the value.",
  fail="A missing backend (e.g. pycaw) says exactly which capability is unavailable and the install command.",
  needs="pip install -e .[control]."),
"computer_control": dict(wave=2, say=[
    "Type hello world", "Press ctrl+s", "Press enter", "Scroll down",
    "اكتب hello في النوتباد / اضغط ctrl+s"],
  test=["Say 'open notepad', then 'type: Muharraqi was here'.",
        "Say 'press ctrl+s' - the Save dialog opens.",
        "Say 'press escape'."],
  passes="Keystrokes land in whatever window is in front. He is BLIND here - pair with screen_process to look.",
  fail="No pyautogui → unavailable + install command.",
  needs="pip install -e .[control]. Tip: click into the target window first."),
"android_control": dict(wave=2, say=[
    "Check the Android phone", "List installed phone apps",
    "Take a screenshot of the phone", "افحص اتصال التلفون"],
  test=["Enable USB debugging, connect and unlock the phone, then approve this computer.",
        "Say 'check the Android phone' - it reports the real serial and model.",
        "Confirm direct input calls are rejected and routed to android_task.",
        "Say 'take a screenshot of the phone' - a real PNG is saved."],
  passes="ADB reports the actual connection/apps/screen; phone input requires android_task.",
  fail="No ADB, no phone, an offline device, and missing USB approval are each named plainly.",
  needs="Android SDK Platform-Tools plus USB debugging, or Android 11+ Wireless debugging with its address and six-digit pairing code."),
"android_task": dict(wave=2, say=[
    "Find this song on YouTube on my phone and play it",
    "Browse Instagram on my phone without posting", "Stop the phone task"],
  test=["Open the Phone dashboard with a connected, authorized Android device.",
        "Start a browsing task and inspect its actual screenshot and action log.",
        "Check completion evidence; a successful tap alone must not count.",
        "Stop a running task; no new inputs should be sent."],
  passes="A bounded observe/act/verify worker controls the actual phone and reports evidence.",
  fail=("Absent apps, login requirements, unavailable metadata and stale screens "
        "are reported honestly."),
  needs=("ADB, existing Gemini vision key and Pillow. Screens are sent to the configured "
         "vision service. Sensitive steps require one-use Phone-board approval.")),
"multi_terminal": dict(wave=2, say=[
    "Start a background job called ping that runs ping google.com -t",
    "Read the ping job", "List the jobs", "Stop the ping job",
    "شغّل مهمة في الخلفية اسمها ping"],
  test=["Start the ping job.", "Talk about something else.",
        "Say 'read the ping job' - live output so far.", "Say 'stop the ping job'."],
  passes="The job keeps running while you do other things; read shows real output; stop ends it.",
  fail="Same refusal list as terminal for destructive commands.",
  needs="Nothing."),
"screen_process": dict(wave=2, say=[
    "Take a screenshot", "What's on my screen?", "Read the error on my screen",
    "خذ سكرين شوت / شنو على شاشتي؟ / اقرأ الخطأ اللي طالع"],
  test=["Say 'take a screenshot' - open your Pictures folder: muharraqi-screenshot-<time>.png is there.",
        "Open any error or window and say 'what's on my screen?'."],
  passes="A real PNG is saved every time. With a question he also describes/reads the screen aloud.",
  fail="If the vision key is out of quota, the screenshot is STILL saved and he says only the reading failed.",
  needs="pip install -e .[control] for capture; GEMINI_API_KEY for describing."),
"youtube_video": dict(wave=2, say=[
    "Play Fairuz on YouTube", "Search YouTube for karak recipe", "Open YouTube trending",
    "شغّل لي فيروز على يوتيوب / افتح الترند"],
  test=["Say 'search youtube for lofi beats' - the results page opens.",
        "Say 'open youtube trending'."],
  passes="YouTube opens in your browser at the right place. 'Summarize' hands over to video_understand and returns a real summary.",
  fail="—",
  needs="Nothing for play/search; summarize needs the video_understand requirements."),

# ───────────── WAVE 3 ─────────────
"second_mind": dict(wave=3, say=[
    "Store this in your vault: the majlis router password is falcon2026",
    "What do you know about the majlis router?", "What's in your vault?",
    "احفظ هالشي في خزنتك: ... / شنو تعرف عن ...؟ / شنو عندك في الخزنة؟"],
  test=["Store a fact with 'store this in your vault: ...'.",
        "Talk about other things, then ask about it - he recalls the exact note.",
        "Try Arabic: store «موعد العزبة يوم الخميس», later ask «شنو تعرف عن العزبة؟».",
        "Ask about something never stored."],
  passes="Exact recall of what was stored, English and Arabic (with/without ال).",
  fail="Unknown topic → 'the vault has nothing about that - I will not invent an answer'.",
  needs="Nothing. Fully offline; notes in data/state/second_mind/."),
"manage_monitor": dict(wave=3, say=[
    "Turn off the screen", "Wake the display", "Set monitor 1 brightness to 50",
    "What monitors do I have?", "طفّي الشاشة / شغّل الشاشة / خفّض إضاءة الشاشة الأولى"],
  test=["Say 'turn off the screen' - displays go black, PC keeps running. Move the mouse to wake.",
        "Say 'set brightness to 60' then 'brightness to 100'.",
        "Say 'what monitors do I have?'."],
  passes="Displays sleep/wake; brightness visibly changes; status names your monitor with its level.",
  fail="No brightness backend → install command spoken.",
  needs="pip install -e .[control] for brightness; power control is built in (Windows)."),
"video_understand": dict(wave=3, say=[
    "Summarize this video: <link>", "What happens in the video clip.mp4 in my downloads?",
    "Look at the photo x.png on my desktop", "لخص لي هالفيديو / شنو في هالمقطع؟"],
  test=["Paste a public YouTube link with 'summarize this video' - answer in ~10 s (watched directly, no download).",
        "Paste a link from another platform (Dailymotion, X, Instagram, TikTok) - he downloads then watches (slower).",
        "Put clip.mp4 in Downloads and ask what happens in it.",
        "Try a private/login-only link."],
  passes="A real description of what is shown and said.",
  fail="Private link → 'needs a login - I can only watch public videos'. A platform that has just broken yt-dlp (TikTok, Aug 2026) → 'this platform is currently blocking the downloader...'.",
  needs="GEMINI_API_KEY; pip install -e .[video] for non-YouTube links (yt-dlp + browser impersonation)."),
"file_processor": dict(wave=3, say=[
    "Read the PDF report.pdf on my desktop", "What does report.pdf say about the budget?",
    "Summarize notes.docx", "اقرأ لي ملف report.pdf اللي على سطح المكتب / شنو يقول عن الميزانية؟"],
  test=["Put any PDF on the Desktop; say 'summarize report.pdf'.",
        "Ask a specific question about its content.",
        "A very short .txt file with no question is read back verbatim (no model call)."],
  passes="A spoken summary or a specific answer from the real text.",
  fail="Missing file → 'could not find'. Unsupported type (.exe) → names what he CAN read.",
  needs="pip install -e .[files]; a Gemini or Groq key for summaries (falls back across the pool)."),
"code_helper": dict(wave=3, say=[
    "Write me a Python script that renames all files in a folder to lowercase",
    "Explain the file C:\\...\\app.py", "Fix the bug in C:\\...\\broken.py",
    "اكتب لي سكربت بايثون ... / اشرح لي هالملف / صلّح الخطأ في ..."],
  test=["Say 'write me a python script that prints the first 10 primes' - a file appears on the Desktop; open it.",
        "Say it again - a _2 copy appears, the first is untouched.",
        "Say 'fix the bug in <path>' - a _fixed copy appears next to the original, original unchanged."],
  passes="Real, runnable code files; never overwrites; fixes are siblings.",
  fail="No key → 'no Gemini or Groq key is configured'.",
  needs="Gemini or Groq key (API pool)."),
"browser_control": dict(wave=3, say=[
    "Open ebay", "Type laptops in the search box and search", "Read the page",
    "Click <visible link text>", "Go back", "Close the browser",
    "افتح ebay ودوّر على laptops / اقرأ الصفحة / اقفل المتصفح"],
  test=["Say 'open ebay' - HIS OWN Chromium window opens (not your Chrome).",
        "Say 'type laptops in the search and search' - a real search runs.",
        "Say 'read the page' - he speaks what is on it.",
        "Say 'click <text you can see>', then 'go back', then 'close the browser'.",
        "Log into a site in that window once - the login survives restarts (persistent profile)."],
  passes="You watch the browser move step by step; the window stays open between commands.",
  fail="Close the window by hand mid-session → next command says the browser was closed, then 'open' relaunches.",
  needs="pip install -e .[browser] then once: playwright install chromium."),

# ───────────── WAVE 4 ─────────────
"self_query": dict(wave=4, say=[
    "What can you do?", "How does file_processor work?", "How is your prompt built?",
    "شنو تقدر تسوي؟ / شلون تشتغل أداة ...؟"],
  test=["Ask 'what can you do?' - the grouped roster with the live count.",
        "Ask 'how does the browser tool work?' - description, arguments, time budget.",
        "Ask 'how is your prompt built?' - the assembly audit (parts, order, size).",
        "Ask 'can you teleport?'."],
  passes="Answers come from the LIVE registry, never from memory.",
  fail="Unknown capability → 'not built' plus a pointer to the overview.",
  needs="Nothing."),
"capability_catalog": dict(wave=4, say=[
    "What have you learned?", "What learned capabilities do you have?",
    "Tell me about the capability called <name>", "شنو تعلمت لحد الحين؟"],
  test=["Before learning anything: ask - honest 'nothing learned yet'.",
        "After learn_capability or skill_installer: ask again - each item labelled runnable or knowledge-only."],
  passes="Only things actually taught at runtime, each with its true kind.",
  fail="—",
  needs="Nothing. Store: data/state/capabilities/<slug>/."),
"learn_capability": dict(wave=4, say=[
    "Learn this from this link: <URL>", "Learn this technique from this video and call it <name>",
    "اتعلم هالشي من هالرابط"],
  test=["Give an article URL explaining a technique (a how-to page).",
        "Give a YouTube tutorial link and a name.",
        "Then 'what have you learned?' - the new entry appears."],
  passes="He tells you WHICH kind he saved: a runnable script (compile-checked) or knowledge to recite. Never claims a script when it is only steps.",
  fail="Unreachable URL / nothing learnable → said plainly.",
  needs="Gemini/Groq key (pool); video links need video_understand's requirements."),
"capability_run": dict(wave=4, say=[
    "Run the capability called <name>", "Run <name> with these arguments: ...",
    "شغّل القدرة اللي اسمها ..."],
  test=["Run a knowledge capability - he recites its steps.",
        "Run a script capability (from a .skill or a learned script) - the spoken result is the script's REAL output."],
  passes="Scripts execute in a subprocess with a timeout; output is quoted, not paraphrased.",
  fail="Unknown name → not found; a failing script → its stderr, honestly.",
  needs="Nothing beyond the capability itself."),
"skill_installer": dict(wave=4, say=[
    "Install the skill file hello.skill on my desktop", "ثبّت ملف المهارة اللي على سطح المكتب"],
  test=["Make a test bundle: a folder with skill.json {\"name\":\"hello\",\"description\":\"says hello\",\"entry\":\"main.py\"} and main.py containing print(\"hello from skill\"); zip them and rename the zip to hello.skill.",
        "Say 'install the skill hello.skill on my desktop'.",
        "Say 'run the capability hello' - you hear 'hello from skill'.",
        "Break main.py (a syntax error), re-zip, install again - refused whole."],
  passes="Valid bundles install and run; invalid ones are refused before anything is saved.",
  fail="Bad manifest / non-compiling script → refused with the reason.",
  needs="Nothing."),
"feature_hub": dict(wave=4, say=[
    "What have you integrated?", "What is waiting for a restart?", "Is the new tool live yet?",
    "شنو أضفت لنفسك؟ / شنو ينتظر إعادة التشغيل؟"],
  test=["Ask 'what have you integrated?' - built-ins, learned capabilities, skills, ext_* tools.",
        "After self_develop/self_expand creates something: 'what is waiting for a restart?' lists it as pending.",
        "After restart_self: it shows as live."],
  passes="A truthful index including the 'on disk but not active yet' state.",
  fail="—",
  needs="Nothing."),
"self_edit": dict(wave=4, say=[
    "Read the file src/muharraqi/tools/weather/tool.py",
    "In src/muharraqi/tools/weather/tool.py replace 'X' with 'Y'",
    "Roll back the weather tool", "اقرأ ملف ... / بدّل ... بـ ... في ملف ... / رجّع الملف"],
  test=["Say 'read src/muharraqi/tools/weather/tool.py' - he reads it.",
        "Ask for a harmless edit (change a word inside a comment). Result says: applied, compiles, needs restart.",
        "Ask for an edit that breaks syntax on purpose (e.g. replace 'def ' with 'def') - he applies, compile-check FAILS, automatic rollback, he says so.",
        "Say 'roll back the weather tool' - previous version restored.",
        "Say 'edit .env' - REFUSED (secrets)."],
  passes="Every change is backed up (data/state/self_edit_backups), compile-checked, rolled back if broken; only .py under src/ and tests/.",
  fail="Outside the tree, secrets, non-.py, a 'find' text that matches 0 or 2+ times → refused with the reason.",
  needs="Nothing. Loaded modules need restart_self to take effect - he says so."),
"self_develop": dict(wave=4, say=[
    "Develop a new tool called dice_roll that returns a random number from 1 to 6",
    "Improve the weather tool so it also reports the UV index",
    "How are your development jobs doing?",
    "طوّر أداة جديدة اسمها ... / حسّن أداة الطقس عشان ... / شلون شغل كلود؟"],
  test=["Say 'develop a new tool called dice_roll that returns a random number 1-6'.",
        "He answers at once: 'Claude Code is on it' - and a terminal opens at the project running the real interactive Claude Code: you watch every step live, and can keep talking to that Claude afterwards.",
        "Keep talking about other things. When Claude finishes (a few minutes), محرقي SPEAKS Claude's summary on his own, then says 'restarting in ten seconds' and relaunches.",
        "After he is back: 'roll a dice' → the new tool runs. 'what have you integrated?' lists it as live.",
        "Say 'develop ... but don't restart' → he reports when done and waits for 'restart yourself'.",
        "If Claude could not do it, he says exactly that and does NOT restart."],
  passes="A real terminal with Claude Code doing the work; the spoken summary is Claude's own SUMMARY line; the gate (tests, ruff, mypy) was run by Claude; restart only after a clean spine check.",
  fail="Claude not installed → 'Claude Code is not installed... install from claude.ai/code'. Claude reports failure → spoken honestly, no restart.",
  needs="Claude Code installed and logged in (claude on PATH). Claude's own quota is used for the work."),
"self_expand": dict(wave=4, say=[
    "Integrate the GitHub repo owner/name into yourself",
    "Add this repo to yourself: https://github.com/owner/name - I want its currency conversion",
    "ضيف لنفسك هالريبو ..."],
  test=["Read the WARNING first: the integrated code runs on your machine - only repos you trust.",
        "Give a small pure-Python repo you own or trust. He clones it (data/state/external_repos/<name>), then: 'Claude Code is now integrating it' - the terminal opens.",
        "When Claude confirms, محرقي speaks the summary and restarts. Then 'what have you integrated?' shows ext_<name> live; call it.",
        "Give a JavaScript repo: Claude's brief tells it to change NOTHING and say why - you hear that honest refusal, and no restart happens.",
        "Give a repo that does not exist → 'I could not clone ... repository not found' immediately."],
  passes="ext_<name> tool with tests, built and gate-checked by Claude; active after the automatic restart.",
  fail="git missing / clone failed / non-Python or un-integrable → each refused with the reason, nothing changed.",
  needs="git on PATH; Claude Code installed. Trust the repo."),
"self_heal": dict(wave=4, say=[
    "Scan for errors", "Run a health check", "Fix the error about <message fragment>",
    "افحص الأخطاء / سوّ فحص شامل / صلّح الخطأ اللي عن ..."],
  test=["Say 'scan for errors' - recent tracebacks from the log + the failure ledger, instantly.",
        "Say 'run a health check' - he runs the whole test suite in the background (a few minutes) and then SPEAKS: 'every test passes and the log is clean', or hands the failures to Claude Code in a terminal, speaks Claude's summary, and restarts.",
        "Say 'fix the error about <fragment>' - same Claude flow for one scanned error (attempt 1/2).",
        "Provoke the same error a third time: 'fix' is REFUSED - 'this one needs you and a real debugger'."],
  passes="Real errors listed; repairs done by Claude with the gate green; loop protection refuses after two heals of the same signature.",
  fail="Nothing in the log → 'nothing to heal' - never a made-up diagnosis. Claude unavailable → honest install message.",
  needs="Claude Code installed for check/fix; scan needs nothing."),
"restart_self": dict(wave=4, say=[
    "Check your spine status", "Restart yourself to apply the changes",
    "افحص حالتك / أعد تشغيل نفسك"],
  test=["Say 'check your spine status' - every source file parse-checked, plus what is pending.",
        "Say 'restart yourself' - he confirms, exits, and comes back on his own within seconds.",
        "After coming back he KNOWS he just restarted (restart marker) - he must not ask to restart again.",
        "Safety proof: break a .py file by hand (syntax error), say 'restart yourself' - REFUSED with the broken file named; fix it, then it works."],
  passes="A clean relaunch; refused when the code cannot parse (he can never brick himself).",
  fail="Unparseable tree → refused, files named.",
  needs="Nothing. He never restarts unless you ask or agree."),
}

# Tools the assistant built for itself through Claude Code (self_develop /
# self_expand) are documented from their own live description, so a new one
# never breaks this generator.
_BUILT = sorted(set(SPECS) - set(G))
for _name in _BUILT:
    G[_name] = dict(wave=5, say=[f"Use {_name.replace('_', ' ')}", f"استخدم {_name}"],
      test=[f"Ask for what its description promises: {SPECS[_name].description[:140]}",
            "Say 'how does " + _name + " work?' (self_query) for its arguments."],
      passes="A real result matching its description, or an honest failure.",
      fail="Anything it cannot do must come back as a plain reason, never a pretend success.",
      needs="Built by Claude Code on request; see data/state/claude_jobs for the brief that made it.")
assert set(G) == set(SPECS), (set(G) ^ set(SPECS))

WAVES = {
    1: ("Wave 1 - Foundations", "The everyday basics: system, apps, web, weather, reminders, memory, honesty ledger."),
    2: ("Wave 2 - Control", "Search, terminal, files, settings, keyboard/mouse, background jobs, screen, YouTube."),
    3: ("Wave 3 - Power tools", "The knowledge vault, displays, video and document understanding, code, a real browser."),
    4: ("Wave 4 - Self-knowledge and self-modification", "Live introspection, learned capabilities, and the airlocked self-modification stack (backup, compile-check, rollback, spine-guarded restart)."),
    5: ("Wave 5 - Built by Claude Code on request", "Tools محرقي had Claude Code build for him (self_develop / self_expand). Documented from their live descriptions."),
}
ORDER = {
    1: ["system_status", "open_web", "open_app", "weather", "reminder", "mic_check",
        "failure_report", "save_memory", "memory_status"],
    2: ["web_search", "terminal", "file_controller", "computer_settings", "computer_control",
        "android_control", "android_task", "multi_terminal", "screen_process", "youtube_video"],
    3: ["second_mind", "manage_monitor", "video_understand", "file_processor", "code_helper",
        "browser_control"],
    4: ["self_query", "capability_catalog", "learn_capability", "capability_run",
        "skill_installer", "feature_hub", "self_edit", "self_develop", "self_expand",
        "self_heal", "restart_self"],
}
if _BUILT:
    ORDER[5] = _BUILT
assert sum(len(v) for v in ORDER.values()) == len(SPECS)

# ── document helpers ─────────────────────────────────────────────────────────

doc = Document()
style = doc.styles["Normal"]
style.font.name = "Calibri"
style.font.size = Pt(11)


def para(text, bold=False, italic=False, size=None, color=None, align=None):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold, run.italic = bold, italic
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor(*color)
    if align:
        p.alignment = align
    return p


def bullets(items, style_name="List Bullet"):
    for item in items:
        doc.add_paragraph(item, style=style_name)


def label(text):
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.bold = True
    r.font.color.rgb = RGBColor(0x1F, 0x4E, 0x79)
    return p


def table(rows, header):
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Light Grid Accent 1"
    for i, h in enumerate(header):
        cell = t.rows[0].cells[i]
        cell.text = ""
        cell.paragraphs[0].add_run(h).bold = True
    for row in rows:
        cells = t.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = str(value)
    doc.add_paragraph()


# ── title page ───────────────────────────────────────────────────────────────

para("محرقي  •  Muharraqi", bold=True, size=28, align=WD_ALIGN_PARAGRAPH.CENTER)
para("Tools Guide", bold=True, size=22, align=WD_ALIGN_PARAGRAPH.CENTER)
para("Every tool - what it does, how to use it, how to test it",
     italic=True, size=13, align=WD_ALIGN_PARAGRAPH.CENTER)
para(f"{len(SPECS)} tools  •  generated {date.today():%d %B %Y} from the live registry",
     size=10, color=(0x59, 0x59, 0x59), align=WD_ALIGN_PARAGRAPH.CENTER)
doc.add_page_break()

# ── before you start ─────────────────────────────────────────────────────────

doc.add_heading("1. Before you start", level=1)
label("Starting Muharraqi")
bullets([
    "muharraqi --check        → is this machine ready? (keys, audio, extras, prompt assembly)",
    "muharraqi                → talk to him for real (voice)",
    "muharraqi --dashboard    → same, plus the browser dashboard (voice button, live log, memory, failures)",
    "muharraqi --offline      → prove the loop with no key or hardware (self-test)",
    "python -m muharraqi ...  → the same commands if 'muharraqi' is not on PATH",
])
label("How tools work")
bullets([
    "You never call a tool by name - you say what you want, and محرقي chooses the tool himself. "
    "Saying the intent clearly ('take a screenshot', 'summarize this PDF') is what triggers the right one.",
    "Only محرقي can call tools. If he ever tells YOU to 'use tool X', that is a bug - report it.",
    "Every tool answers with a real result THIS turn, or an honest reason it could not. "
    "If you ever hear a success you can see did not happen, that is the one bug this project cares about most.",
    "After any code change (yours, mine, or his own via self_edit/self_develop) the running assistant must restart: "
    "either close and relaunch, or say 'restart yourself'.",
])
label("What is installed / needed")
table([
    ["(none)", "the whole test suite, --offline, --check"],
    ["live", "google-genai, sounddevice - the real voice loop, vision, mic_check"],
    ["web", "fastapi, uvicorn - the dashboard"],
    ["telemetry", "psutil - real CPU/memory in system_status"],
    ["control", "pyautogui, pillow, pycaw, screen-brightness-control - settings, keyboard/mouse, screenshots, monitors"],
    ["files", "pypdf, python-docx, openpyxl - file_processor"],
    ["browser", "playwright (+ 'playwright install chromium' once) - browser_control"],
    ["video", "yt-dlp with browser impersonation - non-YouTube video links"],
], header=["Extra (pip install -e .[name])", "Needed for"])
label("Keys (all in .env - never committed, never in settings.json)")
bullets([
    "GEMINI_API_KEY plus the spare pool MUHARRAQI_GEMINI_API_KEYS - voice, vision, text",
    "MUHARRAQI_GROQ_API_KEYS - text fallback when every Gemini key is out of quota; memory consolidation",
    "TAVILY_API_KEY - primary web search (Gemini grounding is the fallback)",
])
label("A good test order")
bullets([
    "Wave 1 → 2 → 3 first: they are safe and cannot change the assistant's own code.",
    "Wave 4 last, and self_edit / self_develop / self_expand / self_heal only when you are ready to review "
    "files afterwards - they modify the project (always with backup and rollback, but still).",
    "Test the honest-failure line of every tool at least once: the wrong file name, the private link, the "
    "unknown app. A plain 'I could not' is a pass; an invented success is a fail.",
])
doc.add_page_break()

# ── the roster at a glance ───────────────────────────────────────────────────

doc.add_heading(f"2. The {len(SPECS)} tools at a glance", level=1)
rows = []
for wave in sorted(ORDER):
    for name in ORDER[wave]:
        rows.append([wave, name, G[name]["say"][0]])
table(rows, header=["Wave", "Tool", "Say, for example"])
doc.add_page_break()

# ── the reference ────────────────────────────────────────────────────────────

section = 3
for wave in sorted(ORDER):
    title, blurb = WAVES[wave]
    doc.add_heading(f"{section}. {title}", level=1)
    para(blurb, italic=True)
    if wave == 4:
        label("Read this before touching the self-modification tools")
        bullets([
            "The airlock: every self-change is backup → write → compile-check → automatic rollback if it "
            "does not parse. Backups live in data/state/self_edit_backups. Only .py files under src/ and tests/ "
            "are touchable; .env, secrets, dotfiles and anything outside the tree are refused by construction.",
            "Loaded modules stay in memory: a change to a file that is already imported does NOTHING until "
            "restart. Every result says so; feature_hub shows what is pending; restart_self applies it.",
            "The spine guard: restart_self parse-checks every source file first and REFUSES to restart if any "
            "is broken - so محرقي can never brick himself. The restart marker makes him wake up knowing he just restarted.",
            "self_expand runs an external repository's code on this machine (after restart). Only integrate "
            "repos you trust and explicitly named. self_heal refuses to heal the same error a third time - "
            "a recurring error means the automatic fix does not hold and needs you.",
            "Honesty line: 'applied and compiles' is what he can prove in a voice turn. 'It works' he can only "
            "say after you or a test have seen it work. He is instructed to say exactly that.",
        ])
    for name in ORDER[wave]:
        spec, g = SPECS[name], G[name]
        doc.add_heading(name, level=2)
        label("What it does")
        para(spec.description)
        props = (spec.parameters or {}).get("properties") or {}
        required = set((spec.parameters or {}).get("required") or [])
        label("Arguments (he fills these in from what you say)")
        if props:
            table(
                [[n + (" *" if n in required else ""), str(m.get("description", "")).strip()]
                 for n, m in props.items()],
                header=["Argument (* required)", "Meaning"],
            )
        else:
            para("None - it takes no arguments.")
        label("What to say")
        bullets(g["say"])
        label("How to test it, step by step")
        bullets(g["test"], style_name="List Number")
        label("What a pass looks like")
        para(g["passes"])
        if g["fail"] and g["fail"] != "—":
            label("The honest-failure check")
            para(g["fail"])
        label("Needs")
        para(f"{g['needs']}  •  Time budget: {spec.timeout_seconds:.0f} s.")
    section += 1
    doc.add_page_break()

# ── where things live ────────────────────────────────────────────────────────

doc.add_heading(f"{section}. Where things are stored", level=1)
para("Everything the assistant writes lives under data/ (inspectable, deletable, never mixed with code):")
table([
    ["data/state/memory.json", "saved facts (save_memory)"],
    ["data/state/journal.jsonl", "the conversation journal (what was said - not tool mechanics)"],
    ["data/state/episodes.jsonl", "distilled sessions with open loops (Groq consolidation)"],
    ["data/state/dialect.md", "the Bahraini dialect knowledge base"],
    ["data/state/reminders.json", "pending reminders (survive restarts)"],
    ["data/state/second_mind/", "the knowledge vault: notes/*.md + index.json"],
    ["data/state/capabilities/<slug>/", "learned capabilities and installed skills (capability.json + script.py)"],
    ["data/state/self_edit_backups/", "the previous version of every self-edited file"],
    ["data/state/browser_profile/", "محرقي's own Chromium profile (logins persist)"],
    ["data/state/video_cache/", "downloaded non-YouTube videos"],
    ["data/state/screenshots/ or ~/Pictures", "screenshots (Pictures preferred)"],
    ["data/logs/muharraqi.log", "the log (self_heal scans it for tracebacks)"],
], header=["Path", "What"])

section += 1
doc.add_heading(f"{section}. Quick test checklist", level=1)
para("Tick each row when you have heard the pass AND provoked the honest failure once.")
table(
    [[name, G[name]["say"][0], G[name]["passes"][:110] + ("…" if len(G[name]["passes"]) > 110 else ""), "☐"]
     for wave in sorted(ORDER) for name in ORDER[wave]],
    header=["Tool", "Say", "Pass when", "Done"],
)

OUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUT)
print("saved:", OUT, OUT.stat().st_size, "bytes")
