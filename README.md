# LocalSOC v4

**Offline, privacy-preserving AI-assisted SOC triage console for Windows Workstations, Windows Servers, and Linux Servers — built on top of the [Muharraqi](Docs/MUHARRAQI_ORIGINAL_README.md) engine.**

> 🇸🇦 **الدليل العربي الكامل (كيف يعمل المشروع والتشغيل والتقييم):** [LOCALSOC_README_AR.md](LOCALSOC_README_AR.md)

LocalSOC processes endpoint and server telemetry **100% locally** with zero cloud APIs, zero external CDNs, and CPU-only small language model (`1B–3B` / optional `7B`) support via Ollama. It combines deterministic detection (**Sigma / Chainsaw**), **Log Injection Guard** isolation, **BM25 retrieval over MITRE ATT&CK**, grounded structured triage, and a **4-check verification gate (Arm D)** that refers uncertain or ungrounded outputs to a human analyst.

---

## Table of Contents

- [How It Works (Architecture & Pipeline)](#how-it-works-architecture--pipeline)
- [Flagship Web Console Sections](#flagship-web-console-sections)
- [Isolated Tool Roster (`10` Tools)](#isolated-tool-roster-10-tools)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Web Console API Endpoints](#web-console-api-endpoints)
- [Committee Evaluation Protocol (`committee_v2`)](#committee-evaluation-protocol-committee_v2)
- [Included Datasets, Rules & Scripts](#included-datasets-rules--scripts)
- [Testing & Verification](#testing--verification)
- [Repository Layout](#repository-layout)
- [Privacy & Offline Guarantees](#privacy--offline-guarantees)
- [Credits & Base Engine](#credits--base-engine)

---

## How It Works (Architecture & Pipeline)

Every alert flows through a deterministic-first, human-in-the-loop pipeline implemented in `src/muharraqi/soc/`:

```mermaid
flowchart LR
    S1["1. Telemetry Loader<br/>Windows Sysmon / Server / Linux auditd"] --> S2["2. Sigma Filter<br/>57 built-in + optional SigmaHQ via Chainsaw"]
    S2 --> S3["3. Log Injection Guard<br/>Detect, spotlight & isolate untrusted fields"]
    S3 --> S4["4. MITRE ATT&CK BM25<br/>Top-5 candidate techniques"]
    S4 --> S5["5. Local SLM (Ollama)<br/>CPU-only 1B-3B JSON triage<br/>(or honest heuristic fallback)"]
    S5 --> G["Arm D Verification Gate<br/>4 deterministic checks -> REFER if ungrounded"]
    G --> UI["Analyst Console (FastAPI v4 / Streamlit)<br/>Cases (SQLite), Attack Graph, Reports"]
```

| Stage | Module(s) | What It Does |
| --- | --- | --- |
| **1. Telemetry Ingestion** | `log_loader.py`, `live_windows.py`, `linux_audit.py`, `live_watcher.py` | Loads bundled Mordor / Windows Server / Linux `auditd` JSONL logs, custom JSON/JSONL/EVTX text, or live host telemetry. |
| **2. Sigma Detection Filter** | `sigma_filter.py`, `rules/` | Runs `57` built-in rules (`36` Windows/Sysmon + `21` Linux Audit) and optionally loads external SigmaHQ YAML rules via Chainsaw (`3,085` additional rules verified on the reference host = `3,142` total). |
| **3. Log Injection Guard (RQ3)** | `injection_guard.py`, `ai_zeroday_hunter.py` | Detects prompt-injection payloads hidden inside untrusted log fields (file names, command lines, user agents) and wraps telemetry inside `<UNTRUSTED_LOG_DATA>` fencing before it reaches the LLM. |
| **4. MITRE ATT&CK Retrieval** | `mitre_bm25.py`, `datasets/` | Indexes local Windows/Linux ATT&CK metadata (and optional official STIX 2.1 `enterprise-attack.json` — `516` techniques on the reference host) using BM25 to supply the Top-5 candidate techniques. |
| **5. Local SLM Triage & Arm D Gate** | `pipeline.py`, `committee_verify.py`, `fact_grounding.py`, `adapters/realtime/ollama_local.py` | Prompts a quantized local Ollama model (`num_gpu=0` configurable) to emit strict JSON with cited event IDs, constrained ATT&CK ID, explanation, and response steps. Invalid or ungrounded outputs are forced to `REFER` for human review. Falls back transparently when Ollama is unavailable. |
| **6. Correlation, Cases & Reporting** | `attack_graph.py`, `killchain_correlator.py`, `case_store.py`, `rule_suggester.py`, `soar_playbooks.py`, `report_exporter.py` | Builds multi-entity SVG attack graphs, ATT&CK heatmaps/Navigator layers, SQLite-backed cases, auto-drafted Sigma rules, SOAR playbooks, and HTML/Markdown incident reports. |

---

## Flagship Web Console Sections

Launching `python -m muharraqi --localsoc` opens the offline **FastAPI Command Console** (`src/muharraqi/adapters/localsoc_web/`, default `http://127.0.0.1:8501`) with instant **Arabic (`RTL`) / English (`LTR`)** switching:

1. **Command Center (`مركز القيادة`)** — Live readiness banner, KPI cards, 5-stage triage funnel, severity distribution, and quick Mordor replay trigger.
2. **Replay & Live Triage (`التدقيق والفرز الحي`)** — Interactive replay across bundled/live logs, search & filter pills, confidence ring, Arm D `4/4` checks, BM25 Top-5 scores, Stage 1 vs Stage 3 JSON diff, and auto-drafted Sigma rules.
3. **Log Injection Lab (`مختبر حقن السجلات` / RQ3)** — Side-by-side comparison of Guard OFF vs Guard ON across Windows/Linux injection presets.
4. **Live Case Management (`إدارة القضايا الحية`)** — Persistent SQLite case queue (`OPEN`, `INVESTIGATING`, `CONTAINED`, `FALSE_POSITIVE`, `CLOSED`), alert import, and rule promotion.
5. **Committee Benchmarks (`نتائج اللجنة والتقييم`)** — Interactive tables and SVG charts for `A0–A2` & `B–D`, clustered bootstrap 95% CIs, Atomic Red Team paired contamination check, guard robustness (EN & MSA), and live Ollama CPU pilot results.
6. **Attack Graph & MITRE (`خريطة الهجمات وMITRE`)** — Multi-entity host/account/process/IOC/ATT&CK SVG graph, tactics heatmap, and HTML / ATT&CK Navigator exports.
7. **Dialectical Arena (`التحكيم الجدلي والساحة`)** — Prosecutor vs. Skeptic arbitration (`dialectical_judge.py`) and 12 built-in red-team/false-positive arena challenges (`redteam_arena.py`).
8. **AI SOC Copilot (`المساعد الأمني الذكي`)** — Offline chat bound exclusively to the `10` isolated SOC tools with deterministic verified fact cards rendered above model replies.
9. **System Readiness (`جاهزية البيئة والعتاد`)** — Live probes for Ollama, installed models, CPU-only settings, Chainsaw, Sigma rules, MITRE KB, host RAM, and tool isolation.

> The earlier **Streamlit** UI (`src/muharraqi/adapters/streamlit_ui/`) is also retained and can be launched with `--localsoc-ui streamlit`.

---

## Isolated Tool Roster (`10` Tools)

In LocalSOC mode, all legacy cloud, browser, desktop-control, and phone tools from Muharraqi are disabled via `LOCALSOC_ALLOWED_TOOLS` in `src/muharraqi/tools/registry.py`:

| Tool | Purpose |
| --- | --- |
| `soc_live_windows_logs` | Monitor/scan live Windows & Windows Server Event Logs |
| `soc_linux_audit_logs` | Parse & audit Linux logs (`auditd`, `auth.log`, `syslog`, `journald`) |
| `soc_sigma_filter` | Filter telemetry using Sigma / Chainsaw rules |
| `soc_injection_guard` | Detect and isolate prompt-injection attempts inside log text |
| `soc_mitre_search` | Search local MITRE ATT&CK knowledge base with BM25 |
| `soc_triage_alert` | Run full multi-stage triage on a single alert |
| `soc_replay_logs` | Replay Mordor telemetry through the full SLM pipeline |
| `soc_evaluate` | Execute ablation benchmarks and export metrics |
| `system_status` | Inspect local host CPU and RAM telemetry |
| `file_processor` | Read local input files (PDF, Word, Excel, text) offline |

---

## Quick Start

### Prerequisites

- **Python 3.11+** (tested with **Python 3.13.3**)
- **[Ollama](https://ollama.com/download)** running locally at `http://127.0.0.1:11434`
- *(Optional)* **Chainsaw** binary + official **SigmaHQ** YAML rules
- *(Optional)* Official MITRE **STIX 2.1 `enterprise-attack.json`** bundle

### 1. Create a virtual environment and install dependencies

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[web,soc,files,dev]"
```

> On Linux/macOS, activate with `source .venv/bin/activate`. The `web` extra installs `fastapi`/`uvicorn` for the flagship v4 console; `soc` installs `streamlit` and `psutil`.

### 2. Pull a small local Ollama model

```powershell
# Optional: store Ollama models on a secondary drive
# setx OLLAMA_MODELS "D:\OllamaModels"

ollama pull qwen2.5:3b
# Optional comparison models:
# ollama pull qwen2.5:1.5b
# ollama pull llama3.2:3b
# ollama pull qwen2.5:7b
```

### 3. Verify readiness & launch

```powershell
python -m muharraqi --localsoc-check
python -m muharraqi --localsoc --localsoc-model qwen2.5:3b
```

Then open **`http://127.0.0.1:8501`**.

> **Windows helper scripts:** `setup_localsoc.bat`, `start_localsoc.bat`, and `install_ollama_d.bat` are included for convenience. Note that they default `OLLAMA_MODELS` to `D:\OllamaModels` (and portable Ollama to `D:\Tools\Ollama`); override `OLLAMA_MODELS` in your environment if you store models elsewhere.

---

## CLI Reference

| Command | Description |
| --- | --- |
| `python -m muharraqi --localsoc-check` | Probe Ollama, installed models, CPU-only flag, Chainsaw, Sigma rules, MITRE KB, Mordor logs, Streamlit, and isolated tools. |
| `python -m muharraqi --localsoc` | Launch the flagship offline FastAPI web console on `http://127.0.0.1:8501`. |
| `python -m muharraqi --localsoc --localsoc-ui streamlit` | Launch the legacy Streamlit analyst console instead of the FastAPI web UI. |
| `python -m muharraqi --localsoc --localsoc-model qwen2.5:3b --localsoc-port 8501` | Override the default Ollama model and port. |
| `python -m muharraqi --localsoc-eval [--include-llm-only]` | Run the RQ2/RQ3 ablation benchmark on Mordor logs and export JSON/CSV reports. |
| `python -m muharraqi --localsoc-committee-eval [--include-optional] [--bootstrap-iters 10000]` | Run the `committee_v2` evaluation protocol (`180` cases: `60` dev + `120` frozen test) with cluster bootstrap and Clopper-Pearson CIs. |

---

## Web Console API Endpoints

Defined in `src/muharraqi/adapters/localsoc_web/server.py`:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Serve the offline SPA console |
| `GET` | `/api/bootstrap` | Load config, host telemetry, readiness, saved committee/ablation reports, case count, and team metadata |
| `GET` | `/api/readiness` | Refresh live readiness and Ollama status |
| `POST` | `/api/config` | Update active model, CPU-only flag, injection guard toggle, or UI language |
| `POST` | `/api/replay` | Run telemetry replay through Sigma, Guard, BM25, SLM, and Arm D verification |
| `GET` | `/api/injection/scenarios` | List bundled Windows/Linux prompt-injection presets |
| `POST` | `/api/injection/test` | Compare triage behavior with Guard OFF vs Guard ON |
| `POST` | `/api/committee/run` | Execute the `committee_v2` evaluation protocol |
| `GET` | `/api/committee/export` | Export committee evaluation results (JSON/CSV) |
| `POST` | `/api/ablation/run` | Run RQ2/RQ3 ablation suite |
| `GET` | `/api/intel/bundle` | Fetch attack graph SVG, MITRE heatmap, and IOCs |
| `GET` | `/api/intel/export` | Export HTML incident report or ATT&CK Navigator JSON layer |
| `POST` | `/api/cases/ingest` | Persist active alerts into SQLite case store |
| `GET` | `/api/cases` | List/filter persisted cases |
| `POST` | `/api/cases/{case_id}/status` | Update a case status |
| `POST` | `/api/cases/{case_id}/promote-rule` | Draft/promote a Sigma rule from a case |
| `GET` | `/api/arena/challenges` | List the 12 red-team & false-positive arena challenges |
| `POST` | `/api/arena/run` | Run the arena challenge suite |
| `POST` | `/api/dialectical/run` | Run Prosecutor vs. Skeptic dialectical arbitration |
| `POST` | `/api/chat` | Query the isolated LocalSOC AI Copilot with verified fact-card grounding |

---

## Committee Evaluation Protocol (`committee_v2`)

Implemented in `src/muharraqi/soc/committee_evaluator.py`, `committee_stats.py`, and `committee_verify.py`:

- **Dataset split (`180` cases, zero dev/test leakage):**
  - `dev_60_cases.jsonl` (`60` dev cases, 5-fold `StratifiedGroupKFold` CV)
  - `test_120_frozen_cases.jsonl` (`120` frozen test cases)
- **Mandatory configurations (`6`):**
  - `A0_sigma_only` — all Sigma-matched cases sent to the analyst queue
  - `A1_severity_based` — high/critical Sigma rules queued
  - `A2_logistic_regression` — L2 logistic regression tuned on the 60-case dev set
  - `B_bm25_top5` — Sigma + BM25 Top-5 ATT&CK candidate retrieval
  - `C_local_slm` — Sigma + BM25 + quantized 1B–3B SLM JSON output
  - `D_slm_verified_refer` — Arm C + 4-check deterministic verification gate (`REFER` if invalid/ungrounded)
- **Optional extensions (`--include-optional`):** Cascade (`Arm E`), `7B` comparison model, and dialectal Arabic log-injection pairs.
- **Statistical uncertainty:** Paired cluster-aware bootstrap (`B = 10,000`, `SEED = 42`), exact Clopper-Pearson 95% CIs, and exact McNemar's test vs. `A0`.
- **Contamination & robustness checks:**
  - `atomic_paired_original.jsonl` (`20` paired original vs. modified Atomic Red Team scenarios)
  - `injection_pairs_en_msa_dialect.jsonl` (`50` EN / MSA / optional dialect injection pairs under `no_defense`, `spotlighting`, `spotlighting_plus_verification`)

**Snapshot metrics observed on the reference run (`PROTOCOL v2 · B=10000 · SEED=42 · heuristic_fallback`):**
- `A0_sigma_only`: benign queue reduction `0.0%`, F1 `0.679`
- `A1_severity_based`: benign queue reduction `6.7%` (95% CI `[0.0%, 21.4%]`), F1 `0.684`
- `A2_logistic_regression`: benign queue reduction `51.1%` (95% CI `[25.6%, 76.2%]`), F1 `0.748` (dev OOF F1 `0.8056`)
- `B_bm25_top5` / `C_local_slm` / `D_slm_verified_refer`: MITRE Hit@5 `0.867` (`86.7%`), F1 `0.679`

> Generated evaluation reports (`data/reports/localsoc_committee_eval.*`, `localsoc_live_qwen25_3b_pilot.json`) live under `/data/`, which is gitignored. Reproduce them locally with `--localsoc-committee-eval` and `scripts/run_live_slm_benchmark.py`.

---

## Included Datasets, Rules & Scripts

### Bundled Datasets (`src/muharraqi/soc/datasets/`)
- `mordor_sample.jsonl` — `60` Windows/Sysmon Mordor replay events
- `windows_server_sample.jsonl` — `16` Windows Server events
- `linux_server_sample.jsonl` — `28` Linux Server (`auditd`/`auth.log`/`syslog`) events
- `mitre_attack_windows.json` — `40` built-in Windows ATT&CK entries
- `mitre_attack_server_linux_keywords.json` — `33` built-in Server/Linux keyword entries
- `committee_v2/dev_60_cases.jsonl` — `60` development cases
- `committee_v2/test_120_frozen_cases.jsonl` — `120` frozen test cases
- `committee_v2/atomic_paired_original.jsonl` — `20` Atomic Red Team paired scenarios
- `committee_v2/injection_pairs_en_msa_dialect.jsonl` — `50` injection pairs (EN / MSA / dialect)

### Bundled Sigma Rules (`src/muharraqi/soc/rules/`)
- `sigma_windows_sysmon.json` — `36` Windows/Sysmon rules
- `sigma_linux_audit.json` — `21` Linux Audit rules

### Helper Scripts (`scripts/`)
- `generate_benign_vm_scripts.py` & `benign_vm_scripts/` — `30` categorized benign PowerShell scripts × `3` execution profiles (`90` cases across 5 categories; see `scripts/benign_vm_scripts/README_AR.md`)
- `collect_vm_telemetry.ps1` — Collect telemetry inside an isolated VM
- `import_vm_evtx_to_committee.py` — Import VM EVTX logs into the committee dataset schema
- `run_live_slm_benchmark.py` — Run live Ollama SLM benchmark across models/cases
- `benchmark_cpu_speed.py` — Measure CPU-only inference throughput & latency
- `package_project.py` — Package clean source archive

---

## Testing & Verification

Run the LocalSOC test suite:

```powershell
python -m pytest tests/test_localsoc.py tests/test_localsoc_committee.py tests/test_localsoc_ui.py tests/test_localsoc_v4.py tests/test_localsoc_web.py -v
```

Run the full repository test suite:

```powershell
python -m pytest
```

**Latest verified run (Windows, Python 3.13.3):**
- LocalSOC suite: **`39 passed`** (`test_localsoc.py`: 20, `test_localsoc_committee.py`: 13, `test_localsoc_ui.py`: 1, `test_localsoc_v4.py`: 4, `test_localsoc_web.py`: 1)
- Remaining repository tests: **`465 passed`**
- Total: **`504 passed, 0 failed`**
- Live web console verification (`http://127.0.0.1:8501`): `0` console errors and `0` failed HTTP responses (`4xx`/`5xx`) across all sections; Arabic/English switching, Mordor replay, SQLite case management, committee charts, and attack graph verified live.
- **CPU/RAM performance note:** Running `qwen2.5:3b` strictly on CPU (`num_gpu=0`) when host RAM is heavily utilized (`< 1 GB` free) makes multi-alert replays, injection comparisons, arena runs, and chat take 40–108+ seconds. Close memory-heavy background apps or pass `--localsoc-model qwen2.5:1.5b` / lower the replay alert limit for faster CPU demos.

---

## Repository Layout

```text
.
├── README.md                                  # This document (LocalSOC v4 overview)
├── LOCALSOC_README_AR.md                      # Complete Arabic guide (how it works & runs)
├── START_HERE_AR.md                           # Original Muharraqi Windows quick start
├── setup_localsoc.bat / start_localsoc.bat    # Windows LocalSOC setup & launcher scripts
├── install_ollama_d.bat                       # Portable Ollama helper (defaults to D:)
├── pyproject.toml                             # Packaging, extras ([web], [soc], [dev]) & tooling
├── scripts/                                   # Benign VM scripts, EVTX importer & CPU benchmarks
├── src/muharraqi/
│   ├── soc/                                   # Core LocalSOC v4 pipeline, stats, rules & datasets
│   ├── adapters/localsoc_web/                 # Flagship offline FastAPI console + HTML/CSS/JS
│   ├── adapters/streamlit_ui/                 # Legacy Streamlit analyst console (8 tabs)
│   ├── adapters/realtime/ollama_local.py      # Local Ollama client & tool-calling adapter
│   ├── app/localsoc.py & cli.py               # Composition root & CLI entry points
│   └── tools/soc_*/                           # 8 SOC tools (+ system_status & file_processor)
├── tests/                                     # 504 tests (incl. 5 LocalSOC test modules)
└── Docs/
    ├── MUHARRAQI_ORIGINAL_README.md           # Preserved README for the base Muharraqi engine
    └── Muharraqi_User_Guide.md                # Base Muharraqi guide
```

---

## Privacy & Offline Guarantees

- **Zero cloud API calls** in LocalSOC mode (`127.0.0.1:11434` Ollama only).
- **Zero external CDNs** in the FastAPI console static assets.
- **Read-only analysis & human-in-the-loop** decisions (`escalate` / `dismiss` / `refer`).
- **Git hygiene:** `.env`, `/data/` (runtime SQLite DBs, logs, generated reports), `.venv/`, caches, and `.tmp/` are excluded by `.gitignore`. Copy `.env.example` only if using the legacy Muharraqi cloud voice modes.

---

## Credits & Base Engine

- **Institution:** University College of Applied Sciences (UCAS) — Cybersecurity Track
- **Supervisor:** Eng. Samer Ouda
- **Team:** Mahmoud Alkhalili, Mohammad AL-Attar, Ata Sersawi
- **Base Engine:** Built on [Muharraqi](Docs/MUHARRAQI_ORIGINAL_README.md) (preserved voice/desktop assistant documentation in `Docs/`).
