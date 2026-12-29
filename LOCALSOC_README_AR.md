# LocalSOC v4 — الدليل العربي الكامل (كيف يعمل المشروع)

مساعد ذكاء اصطناعي محلي لمحللي الأمن السيبراني (SOC Analysts) يعمل **أوفلاين 100%** على أجهزة Windows العادية **بدون إنترنت وبدون GPU وبدون أي API مدفوع**، مبنيّ على محرك **Muharraqi** (توثيق المحرك الأصلي محفوظ في [Docs/MUHARRAQI_ORIGINAL_README.md](Docs/MUHARRAQI_ORIGINAL_README.md)).

للملخص الإنجليزي السريع راجع [README.md](README.md).

---

## 1. كيف يعمل المشروع؟ (مراحل خط المعالجة)

كل سجل أو إنذار يمر بمسار **حتمي أولاً مع إشراف بشري** داخل `src/muharraqi/soc/`:

```text
1. تحميل السجلات (Windows Sysmon / Windows Server / Linux auditd)
        ↓
2. فلترة Sigma / Chainsaw (57 قاعدة مدمجة + قواعد SigmaHQ اختيارية)
        ↓
3. حارس حقن السجلات (Log Injection Guard — RQ3) لعزل النصوص غير الموثوقة
        ↓
4. استرجاع MITRE ATT&CK بخوارزمية BM25 (أقرب 5 تقنيات مرشحة)
        ↓
5. نموذج لغة محلي صغير عبر Ollama (1B–3B على المعالج، أو بديل Fallback حتمي صريح)
        ↓
6. بوابة التحقق الحتمي (Arm D — 4 فحوصات): أي مخرج غير صالح أو غير مسند → REFER للمحلل البشري
        ↓
7. العرض والترابط: لوحة الويب v4، إدارة القضايا (SQLite)، خريطة الهجمات، التقارير وقواعد Sigma المقترحة
```

### تفاصيل المراحل والملفات المسؤولة
| المرحلة | الملفات داخل `src/muharraqi/soc/` | الدور |
| --- | --- | --- |
| **1. السجلات** | `log_loader.py`، `live_windows.py`، `linux_audit.py`، `live_watcher.py` | قراءة سجلات Mordor وWindows Server وLinux `auditd`/`auth.log`/`syslog` أو السجلات الحية أو ملفات JSON/JSONL/EVTX. |
| **2. فلتر Sigma** | `sigma_filter.py`، `rules/` | تشغيل `57` قاعدة مدمجة (`36` Windows/Sysmon + `21` Linux Audit)، مع دعم تشغيل قواعد SigmaHQ YAML الخارجية عبر Chainsaw (`3,085` قاعدة إضافية على جهاز التطوير = `3,142` إجمالي). |
| **3. حارس الحقن** | `injection_guard.py`، `ai_zeroday_hunter.py` | كشف أوامر الحقن المزروعة داخل حقول السجلات (أسماء الملفات أو الأوامر) وعزلها داخل `<UNTRUSTED_LOG_DATA>` قبل إرسالها للنموذج. |
| **4. استرجاع MITRE** | `mitre_bm25.py`، `datasets/` | بحث BM25 في قاعدة ATT&CK المحلية (`40` تقنية Windows + `33` مدخل Server/Linux مدمجة)، مع دعم ملف `enterprise-attack.json` الرسمي من MITRE (`516` تقنية على جهاز التطوير). |
| **5. النموذج وبوابة Arm D** | `pipeline.py`، `committee_verify.py`، `fact_grounding.py` | توليد JSON مقيّد بأرقام الأحداث وتقنيات ATT&CK المرشحة؛ أي فشل أو نقص دليل يُحال تلقائياً لحالة `REFER`. يدعم وضع `CPU-Only` (`num_gpu=0`) عبر `adapters/realtime/ollama_local.py`. |
| **6. التحليل المتقدم** | `attack_graph.py`، `killchain_correlator.py`، `case_store.py`، `rule_suggester.py`، `soar_playbooks.py`، `report_exporter.py` | رسم خريطة الهجمات SVG، خريطة حرارة MITRE وملف Navigator، حفظ القضايا في SQLite، اقتراح قواعد Sigma تلقائياً، خطط استجابة SOAR، وتصدير تقارير HTML/Markdown. |

---

## 2. أقسام واجهة الويب الجديدة (LocalSOC v4)

عند تشغيل `python -m muharraqi --localsoc` تفتح واجهة **FastAPI أوفلاين بالكامل** (بدون أي CDN خارجي) على `http://127.0.0.1:8501` مع تبديل فوري بين **العربية (`RTL`) والإنجليزية (`LTR`)**:

1. **مركز القيادة (`Command Center`):** حالة Ollama والنموذج، مؤشرات الأداء، قمع الفرز ذو 5 مراحل، توزيع الخطورة، وتشغيل سريع لسيناريو Mordor.
2. **التدقيق والفرز الحي (`Replay & Live Triage`):** بحث وفلاتر، درج تفاصيل لكل إنذار (درجة الثقة، فحوصات Arm D `4/4`، أفضل 5 تقنيات BM25، مقارنة المرحلة 1 مقابل 3، وقاعدة Sigma المقترحة تلقائياً).
3. **مختبر حقن السجلات (`Log Injection Lab` / RQ3):** تجربة حقن Windows/Linux ومقارنة سلوك النظام مع تشغيل الحارس وإيقافه.
4. **إدارة القضايا الحية (`Case Management`):** استيراد الإنذارات إلى SQLite وتغيير الحالة (`OPEN` / `INVESTIGATING` / `CONTAINED` / `FALSE_POSITIVE` / `CLOSED`) وترقية قاعدة Sigma من قضية.
5. **نتائج اللجنة والتقييم (`Committee Benchmarks`):** عرض `180` حالة (`dev=60` و`test=120`)، جداول `A0–A2` و`B–D` مع فواصل الثقة، فحص Atomic Red Team المزدوج، ومتانة الحارس (إنجليزي وفصحى)، وتجربة Ollama الحية.
6. **خريطة الهجمات وMITRE (`Attack Graph & MITRE`):** رسم SVG متعدد الكيانات (الأجهزة، الحسابات، العمليات، مؤشرات الاختراق IOCs، وتقنيات ATT&CK) مع تصدير HTML وATT&CK Navigator.
7. **التحكيم الجدلي والساحة (`Dialectical Arena`):** تحكيم `Prosecutor vs. Skeptic` (`dialectical_judge.py`) و`12` تحدّي اختبار في الساحة (`redteam_arena.py`).
8. **المساعد الأمني الذكي (`AI SOC Copilot`):** محادثة محلية محصورة فقط بالأدوات الـ `10` المعزولة مع جدول حقائق موثّق حتمياً فوق كل رد.
9. **جاهزية البيئة والعتاد (`System Readiness`):** فحص حيّ لـ Ollama، النماذج المثبتة، وضع CPU، Chainsaw، قواعد Sigma، MITRE، الذاكرة RAM، والأدوات المعزولة.

> واجهة `Streamlit` السابقة (8 تبويبات) ما زالت موجودة في `src/muharraqi/adapters/streamlit_ui/` ويمكن تشغيلها عبر `--localsoc-ui streamlit`.

---

## 3. الأدوات الـ 10 المعزولة في وضع LocalSOC

يعطّل النظام كل أدوات Muharraqi القديمة (السحابة، المتصفح، التحكم بالهاتف وسطح المكتب) ويُفعّل فقط `LOCALSOC_ALLOWED_TOOLS` في `src/muharraqi/tools/registry.py`:

- `soc_live_windows_logs` — مراقبة وفحص سجلات Windows / Windows Server الحية.
- `soc_linux_audit_logs` — تدقيق سجلات Linux (`auditd`، `auth.log`، `syslog`، `journald`).
- `soc_sigma_filter` — الفلترة بقواعد Sigma / Chainsaw.
- `soc_injection_guard` — كشف وعزل حقن السجلات.
- `soc_mitre_search` — البحث بـ BM25 في قاعدة MITRE ATT&CK المحلية.
- `soc_triage_alert` — فرز إنذار واحد عبر كل المراحل.
- `soc_replay_logs` — إعادة تشغيل سجلات Mordor بالكامل.
- `soc_evaluate` — تشغيل دراسة الحذف والتقييم (Ablation Study).
- `system_status` — فحص استهلاك المعالج والذاكرة.
- `file_processor` — قراءة الملفات المحلية (PDF، Word، Excel، نصوص).

---

## 4. التثبيت والتشغيل

### المتطلبات
- **Python 3.11+** (تم الاختبار على **Python 3.13.3**).
- برنامج **[Ollama](https://ollama.com/download)** يعمل محلياً على `127.0.0.1:11434`.
- *(اختياري)* أداة **Chainsaw** ومجلد قواعد **SigmaHQ** YAML، وحزمة **MITRE STIX 2.1 `enterprise-attack.json`**.

### خطوات التشغيل السريع (PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[web,soc,files,dev]"

# اختياري: تخزين نماذج Ollama على قرص ثاني بدل C:
# setx OLLAMA_MODELS "D:\OllamaModels"

ollama pull qwen2.5:3b
python -m muharraqi --localsoc-check
python -m muharraqi --localsoc --localsoc-model qwen2.5:3b
```
ثم افتح المتصفح على: `http://127.0.0.1:8501`

> **ملاحظة حول ملفات `.bat`:** الملفات `setup_localsoc.bat` و`start_localsoc.bat` و`install_ollama_d.bat` جاهزة لويندوز، وهي تستخدم افتراضياً `OLLAMA_MODELS=D:\OllamaModels` و`D:\Tools\Ollama` (عدّل المتغير إن كانت النماذج في مسار مختلف).

### أهم أوامر سطر الأوامر (CLI)
```powershell
# فحص جاهزية البيئة والأدوات
python -m muharraqi --localsoc-check

# تشغيل واجهة الويب الجديدة (الافتراضية) مع اختيار نموذج ومنفذ
python -m muharraqi --localsoc --localsoc-model qwen2.5:3b --localsoc-port 8501

# تشغيل واجهة Streamlit القديمة
python -m muharraqi --localsoc --localsoc-ui streamlit

# تشغيل دراسة الحذف RQ2/RQ3 (تصدير JSON/CSV)
python -m muharraqi --localsoc-eval --include-llm-only

# تشغيل تقييم اللجنة المحدّث (180 حالة: 60 تطوير + 120 اختبار مجمّد)
python -m muharraqi --localsoc-committee-eval --bootstrap-iters 10000
# ومع الإضافات الاختيارية (Arm E cascade + 7B + اللهجة العامية):
python -m muharraqi --localsoc-committee-eval --include-optional
```

---

## 5. مسارات الـ API في واجهة الويب (`server.py`)

- **النظام والتهيئة:** `GET /`، `GET /api/bootstrap`، `GET /api/readiness`، `POST /api/config`
- **الفرز والحقن:** `POST /api/replay`، `GET /api/injection/scenarios`، `POST /api/injection/test`
- **التقييم:** `POST /api/committee/run`، `GET /api/committee/export`، `POST /api/ablation/run`
- **الاستخبارات والخريطة:** `GET /api/intel/bundle`، `GET /api/intel/export`
- **القضايا (SQLite):** `POST /api/cases/ingest`، `GET /api/cases`، `POST /api/cases/{case_id}/status`، `POST /api/cases/{case_id}/promote-rule`
- **التحكيم والمحادثة:** `GET /api/arena/challenges`، `POST /api/arena/run`، `POST /api/dialectical/run`، `POST /api/chat`

---

## 6. بروتوكول تقييم اللجنة (`committee_v2`)

منفّذ داخل `committee_evaluator.py` و`committee_stats.py` و`committee_verify.py`:

- **البيانات (`180` حالة بدون أي تسريب بين التطوير والاختبار):** `dev_60_cases.jsonl` (`60` حالة مع `5-fold StratifiedGroupKFold CV`) و`test_120_frozen_cases.jsonl` (`120` حالة اختبار مجمّدة).
- **المقارنات الإلزامية (`6`):**
  1. `A0_sigma_only` — كل ما تطابقه Sigma يصل لطابور المحلل.
  2. `A1_severity_based` — تصعيد القواعد ذات الخطورة `high`/`critical`.
  3. `A2_logistic_regression` — انحدار لوجستي L2 مُعايَر على مجموعة التطوير.
  4. `B_bm25_top5` — Sigma + استرجاع BM25 لأفضل 5 تقنيات ATT&CK.
  5. `C_local_slm` — Sigma + BM25 + نموذج لغة محلي صغير 1B–3B.
  6. `D_slm_verified_refer` — الذراع C مع بوابة التحقق الحتمي (4 فحوصات وإحالة `REFER` عند نقص الدليل).
- **فحوصات عدم اليقين والمتانة:**
  - Cluster Bootstrap مزدوج (`B = 10,000`، `SEED = 42`)، فواصل ثقة `Clopper-Pearson 95%`، واختبار `McNemar` الدقيق مقابل `A0`.
  - فحص تلوث بيانات `Atomic Red Team` (`20` سيناريو أصلي مقابل معدّل).
  - اختبار متانة حارس الحقن (`50` زوجاً: إنجليزي وفصحى إلزامياً، وعامية اختيارياً) تحت 3 أوضاع: `no_defense`، `spotlighting`، `spotlighting_plus_verification`.

**ملخص الأرقام المرجعية المرصودة في التقرير (`heuristic_fallback`):**
- `A0_sigma_only`: خفض السليم `0.0%` | F1 `0.679`
- `A1_severity_based`: خفض السليم `6.7%` (CI: `[0.0%, 21.4%]`) | F1 `0.684`
- `A2_logistic_regression`: خفض السليم `51.1%` (CI: `[25.6%, 76.2%]`) | F1 `0.748` (تطوير OOF F1 `0.8056`)
- `B_bm25_top5` / `C_local_slm` / `D_slm_verified_refer`: دقة `MITRE Hit@5` = `86.7%` (`0.867`) | F1 `0.679`

---

## 7. البيانات والسكريبتات المرفقة

- **البيانات (`src/muharraqi/soc/datasets/`):** `mordor_sample.jsonl` (`60`)، `windows_server_sample.jsonl` (`16`)، `linux_server_sample.jsonl` (`28`)، `mitre_attack_windows.json` (`40`)، `mitre_attack_server_linux_keywords.json` (`33`)، ومجلد `committee_v2/` (`60` تطوير، `120` اختبار مجمّد، `20` Atomic مزدوج، `50` زوج حقن).
- **السكريبتات (`scripts/`):**
  - `generate_benign_vm_scripts.py` ومجلد `benign_vm_scripts/` (`30` سكربت حميد × `3` أوضاع تشغيل = `90` حالة عبر 5 فئات).
  - `collect_vm_telemetry.ps1` و`import_vm_evtx_to_committee.py` لجمع واستيراد سجلات EVTX من بيئة VM معزولة.
  - `run_live_slm_benchmark.py` و`benchmark_cpu_speed.py` لقياس أداء النماذج المحلية على المعالج.
  - `package_project.py` لتجهيز حزمة نظيفة من المصدر.

---

## 8. الاختبارات والأداء

```powershell
# اختبارات LocalSOC فقط (39 اختباراً)
python -m pytest tests/test_localsoc.py tests/test_localsoc_committee.py tests/test_localsoc_ui.py tests/test_localsoc_v4.py tests/test_localsoc_web.py -v

# جميع اختبارات المستودع (504 اختبارات)
python -m pytest
```

**آخر تحقق فعلي:** `39/39` ناجح في اختبارات LocalSOC و`465/465` في بقية المستودع (**`504/504` ناجح**)، وفحص الواجهة الحية على `127.0.0.1:8501` بدون أي أخطاء console أو استجابات `4xx`/`5xx`.

> **ملاحظة أداء:** عند تشغيل `qwen2.5:3b` على المعالج فقط (`num_gpu=0`) مع امتلاء الذاكرة RAM (`< 1 GB` متاحة)، قد تأخذ عمليات التحليل الكثيفة عبر Ollama أكثر من دقيقة. لتحسين السرعة: أغلق البرامج الثقيلة في الخلفية، أو استخدم `qwen2.5:1.5b`، أو قلّل حد الإنذارات أثناء العرض الحي.

---

## 9. الفريق والجهة الأكاديمية

- **الجهة:** الكلية الجامعية للعلوم التطبيقية (UCAS) — مسار الأمن السيبراني
- **المشرف:** م. سامر عودة (Eng. Samer Ouda)
- **الفريق:** محمود الخليلي، محمد العطار، عطا سرساوي
