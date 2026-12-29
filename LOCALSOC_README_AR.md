# LocalSOC (على محرك محرقي — نسخة قرص D)

مساعد ذكاء اصطناعي محلي لمحللي الأمن السيبراني (SOC Analysts) يعمل **أوفلاين بالكامل على جهاز عادي بدون إنترنت وبدون GPU وبدون أي API مدفوع**، مبنيّ على معمارية **Muharraqi** ومخصّص لتطبيق مقترح مشروع التخرج **LocalSOC**.

## مراحل خط المعالجة (Pipeline)
1. **Stage 1 — سجلات Windows و Sysmon:** تحميل وإعادة تشغيل (Replay) سجلات OTRF Mordor المدمجة (`mordor_sample.jsonl`) أو ملفات JSON/JSONL/EVTX مخصصة.
2. **Stage 2 — الفلتر الأمني (Sigma عبر Chainsaw / محرك Sigma بايثون):** يختصر آلاف الأحداث الطبيعية إلى عشرات الإنذارات المشبوهة فقط دون أي حمل على النموذج اللغوي.
3. **Stage 3 — حارس حقن السجلات (Log Injection Guard):** يكشف ويعزل النصوص المخادعة المزروعة داخل السجلات (أسماء الملفات أو سطور الأوامر) قبل وصولها للنموذج (مع إمكانية تشغيل/إيقاف الحارس للمقارنة في RQ3).
4. **Stage 4 — الاسترجاع (BM25 على MITRE ATT&CK):** يجلب أقرب 5 تقنيات مرشحة من قاعدة MITRE ATT&CK المحلية (ويدعم تحميل ملف `enterprise-attack.json` الرسمي من MITRE).
5. **Stage 5 — نموذج لغة محلي صغير (Ollama 1B–3B / 7B):** يعمل على `127.0.0.1:11434` مع دعم وضع `CPU-Only` (`num_gpu=0`) واستدعاء أدوات Muharraqi المعزولة.
6. **Stage 6 — لوحة المحلل (Streamlit):** تضم المحادثة الذكية، إعادة تشغيل الهجمات، مختبر حقن السجلات للعرض أمام اللجنة، وجداول دراسة الحذف والتقييم (CSV/JSON).

## الأدوات المفعّلة في وضع LocalSOC (عزل الأدوات القديمة)
في وضع LocalSOC يتم عزل وتعطيل أدوات محرقي السحابية والقديمة، وتُفعّل فقط:
- `soc_sigma_filter` — الفلترة بقواعد Sigma / Chainsaw
- `soc_injection_guard` — كشف وعزل حقن السجلات
- `soc_mitre_search` — البحث بـ BM25 في قاعدة MITRE ATT&CK
- `soc_triage_alert` — فرز إنذار واحد عبر كل المراحل
- `soc_replay_logs` — إعادة تشغيل سجلات Mordor
- `soc_evaluate` — تشغيل دراسة الحذف (Ablation Study)
- `system_status` و `file_processor` — فحص موارد الجهاز وقراءة الملفات المحلية

## التشغيل السريع على Windows
1. شغّل `setup_localsoc.bat` لإنشاء البيئة وتثبيت المتطلبات على قرص `D:`.
2. **مهم لمساحة القرص:** وجّه مجلد نماذج Ollama إلى قرص `D:` (لتجنّب امتلاء قرص `C:`) عبر PowerShell أو CMD:
   ```bat
   setx OLLAMA_MODELS "D:\OllamaModels"
   ```
   ثم أعد فتح الطرفية وشغّل Ollama وحمّل النموذج الصغير:
   ```bat
   ollama pull qwen2.5:3b
   ```
   *(وللمقارنة البحثية في RQ1 يمكن أيضاً تحميل `ollama pull qwen2.5:1.5b` و `ollama pull llama3.2:3b` و `ollama pull qwen2.5:7b`).*
3. شغّل واجهة المحلل:
   ```bat
   start_localsoc.bat
   ```
   أو عبر سطر الأوامر:
   ```bat
   .venv\Scripts\python.exe -m muharraqi --localsoc-check
   .venv\Scripts\python.exe -m muharraqi --localsoc
   .venv\Scripts\python.exe -m muharraqi --localsoc-eval
   ```
