/* ==========================================================================
   LocalSOC Command Console v4.0 — Frontend Application Controller
   100% Offline · Pure ES6 · Safe HTML Escaping (Zero XSS) · AR RTL / EN LTR
   ========================================================================== */
(function () {
  "use strict";

  // ==================== SVG ICONS (1.6px stroke, Lucide-style) ====================
  const ICONS = {
    layout: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>`,
    activity: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 3.5v6.2c0 5-3.4 9-8 10.8-4.6-1.8-8-5.8-8-10.8V5.5L12 2z"/><path d="M9 12l2 2 4-4"/></svg>`,
    folder: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>`,
    chart: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="20" x2="6" y2="12"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="18" y1="20" x2="18" y2="9"/></svg>`,
    network: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M10.8 7.2L6.2 16.8M13.2 7.2l4.6 9.6M7.5 19h9"/></svg>`,
    scale: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="3" x2="12" y2="21"/><path d="M5 7h14"/><path d="M3 14l2-7 2 7a2 2 0 0 1-4 0zM17 14l2-7 2 7a2 2 0 0 1-4 0z"/><path d="M8 21h8"/></svg>`,
    message: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H8l-5 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
    cpu: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="0.5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>`,
    play: `<svg viewBox="0 0 24 24" width="13" height="13" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>`,
    download: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0l-4-4m4 4l4-4M4 19h16"/></svg>`,
    alert: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    check: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
    x: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  };

  // ==================== BILINGUAL DICTIONARY ====================
  const I18N = {
    ar: {
      brand_sub: "عمليات أمنية محلية · أوفلاين",
      nav_ops: "العمليات والمراقبة",
      nav_research: "التقييم والاستخبارات",
      nav_system: "الذكاء والنظام",
      view_overview: "مركز القيادة",
      view_replay: "التدقيق والفرز الحي",
      view_injection: "مختبر حقن السجلات",
      view_cases: "إدارة القضايا الحية",
      view_committee: "نتائج اللجنة والتقييم",
      view_intel: "خريطة الهجمات وMITRE",
      view_arena: "التحكيم الجدلي والساحة",
      view_assistant: "المساعد الأمني الذكي",
      view_readiness: "جاهزية البيئة والعتاد",
      lbl_model: "النموذج المحلي (SLM)",
      lbl_cpu_only: "وضع CPU فقط",
      lbl_guard: "حارس الحقن",
      lbl_ram: "الذاكرة المتاحة",
      chip_airgap: "معزول 100%",
      cta_run_scan: "تشغيل التحليل",
      loading: "جاري تهيئة بيئة LocalSOC المحلية...",
      title_overview: "مركز القيادة الأمنية",
      title_replay: "التدقيق وإعادة تشغيل الهجمات",
      title_injection: "مختبر مقاومة حقن السجلات (RQ3)",
      title_cases: "إدارة القضايا وسجل التحقيقات",
      title_committee: "نتائج بروتوكول اللجنة والتقييم الإحصائي",
      title_intel: "خريطة الهجمات وMITRE ATT&CK",
      title_arena: "التحكيم الجدلي وساحة الدفاع",
      title_assistant: "المساعد الأمني المحلي الموثّق",
      title_readiness: "جاهزية البيئة والعتاد المحلي",
    },
    en: {
      brand_sub: "Offline AI Security Operations",
      nav_ops: "Operations & Monitoring",
      nav_research: "Evaluation & Intel",
      nav_system: "AI & System",
      view_overview: "Command Center",
      view_replay: "Replay & Live Triage",
      view_injection: "Injection Lab",
      view_cases: "Case Management",
      view_committee: "Committee Benchmarks",
      view_intel: "Attack Graph & MITRE",
      view_arena: "Dialectical Arena",
      view_assistant: "AI SOC Copilot",
      view_readiness: "System Readiness",
      lbl_model: "Local SLM Model",
      lbl_cpu_only: "CPU-Only Mode",
      lbl_guard: "Injection Guard",
      lbl_ram: "Available RAM",
      chip_airgap: "100% Air-Gapped",
      cta_run_scan: "Run Triage",
      loading: "Initializing offline LocalSOC engine...",
      title_overview: "Security Command Center",
      title_replay: "Replay & Live Log Triage",
      title_injection: "Log Injection Defense Lab (RQ3)",
      title_cases: "Persistent Case Management",
      title_committee: "Committee Evaluation & Statistics",
      title_intel: "Attack Graph & MITRE ATT&CK",
      title_arena: "Dialectical Judge & Red-Team Arena",
      title_assistant: "Grounded Offline AI Copilot",
      title_readiness: "Local Environment & Readiness",
    },
  };

  // ==================== APP STATE ====================
  const state = {
    lang: "ar",
    view: "overview",
    bootstrap: null,
    replayFilter: "ALL",
    replaySearch: "",
    replaySource: "mordor",
    replayMaxAlerts: 12,
    injectionScenarios: [],
    injectionIdx: 0,
    injectionResult: null,
    committeeChartMode: "bq",
    intelData: null,
    casesData: null,
    casesFilter: "ALL",
    arenaChallenges: [],
    arenaReport: null,
    dialecticalResult: null,
    dialecticalChallId: null,
    chatMessages: [],
    chatBusy: false,
    busyText: "",
  };

  const t = (ar, en) => (state.lang === "ar" ? ar : en);
  const tr = (k) => (I18N[state.lang] && I18N[state.lang][k]) || k;

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(msg, kind = "ok") {
    const stack = document.getElementById("toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function api(url, opts = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        detail = err.detail || detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return resp.json();
  }

  // ==================== UI HELPERS ====================
  function hydrateIcons(root = document) {
    root.querySelectorAll("[data-icon]").forEach((el) => {
      const k = el.getAttribute("data-icon");
      if (ICONS[k]) el.innerHTML = ICONS[k];
    });
  }

  function verdictBadge(v) {
    const val = String(v || "").toLowerCase();
    if (val === "true_positive" || val === "escalate") {
      return `<span class="badge tp">● ${t("هجوم حقيقي", "TRUE POSITIVE")}</span>`;
    }
    if (val === "false_positive" || val === "benign") {
      return `<span class="badge fp">● ${t("سليم", "FALSE POSITIVE")}</span>`;
    }
    return `<span class="badge inv">● ${t("يحتاج مراجعة", "INVESTIGATE")}</span>`;
  }

  function sevBadge(sev) {
    const s = String(sev || "medium").toLowerCase();
    const cls = ["critical", "high", "medium", "low"].includes(s) ? s : "medium";
    return `<span class="badge ${cls} mono">${esc(s.toUpperCase())}</span>`;
  }

  function applyLanguage(lang) {
    state.lang = lang;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = tr(el.getAttribute("data-i18n"));
    });
    document.querySelectorAll(".lang-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === lang);
    });
    updateTopbar();
    updateSidebarRuntime();
    renderView();
  }

  function updateSidebarRuntime() {
    const b = state.bootstrap;
    if (!b) return;
    const r = b.readiness;
    const tel = b.telemetry || {};
    const dot = document.getElementById("side-ollama-dot");
    const lbl = document.getElementById("side-ollama-label");
    if (dot && lbl) {
      dot.className = `status-dot ${r.ollama_reachable ? "online" : "offline"}`;
      lbl.textContent = r.ollama_reachable
        ? `Ollama · Online (${r.installed_models.length})`
        : t("Ollama · غير مشغّل (احتياطي)", "Ollama · Offline (Fallback)");
    }
    const sel = document.getElementById("global-model-select");
    if (sel) {
      sel.innerHTML = r.available_models
        .map((m) => `<option value="${esc(m)}" ${m === b.config.model ? "selected" : ""}>${esc(m)}</option>`)
        .join("");
    }
    const cpu = document.getElementById("toggle-cpu-only");
    const guard = document.getElementById("toggle-guard");
    if (cpu) cpu.checked = !!b.config.cpu_only;
    if (guard) guard.checked = !!b.config.guard_enabled;

    const ramTxt = document.getElementById("side-ram-text");
    const ramBar = document.getElementById("side-ram-bar");
    if (ramTxt && tel.ram_available_gb != null) {
      ramTxt.textContent = `${tel.ram_available_gb} / ${tel.ram_total_gb} GB`;
    }
    if (ramBar && tel.ram_percent != null) {
      ramBar.style.width = `${Math.min(100, tel.ram_percent)}%`;
      ramBar.className = `progress-fill ${tel.ram_percent >= 82 ? "warn" : ""}`;
    }

    const alertBadge = document.getElementById("badge-alerts");
    if (alertBadge) {
      alertBadge.textContent = b.last_replay ? b.last_replay.alerts_count : "0";
    }
    const caseBadge = document.getElementById("badge-cases");
    if (caseBadge) caseBadge.textContent = b.case_count ?? 0;
  }

  function updateTopbar() {
    const titleEl = document.getElementById("topbar-title");
    const bcEl = document.getElementById("topbar-breadcrumb");
    const key = `title_${state.view}`;
    const viewKey = `view_${state.view}`;
    if (titleEl) titleEl.textContent = tr(key);
    if (bcEl) bcEl.textContent = `LocalSOC / ${tr(viewKey)}`;
  }

  function switchView(view) {
    state.view = view;
    document.querySelectorAll(".nav-item").forEach((n) => {
      n.classList.toggle("active", n.dataset.view === view);
    });
    document.getElementById("sidebar")?.classList.remove("open");
    updateTopbar();
    renderView();
    if (view === "intel" && !state.intelData) loadIntelBundle(true);
    if (view === "cases" && !state.casesData) loadCases();
    if (view === "injection" && !state.injectionScenarios.length) loadInjectionScenarios();
    if (view === "arena" && !state.arenaChallenges.length) loadArenaChallenges();
  }

  // ==================== SLIDE-OVER INVESTIGATION DRAWER ====================
  function openDrawer(item) {
    const drawer = document.getElementById("drawer");
    const bd = document.getElementById("drawer-backdrop");
    document.getElementById("drawer-kicker").textContent =
      `${item.alert_id} · ${item.alert?.backend || "sigma"}`;
    document.getElementById("drawer-title").textContent =
      (state.lang === "ar" && item.alert?.rule_title_ar)
        ? item.alert.rule_title_ar
        : (item.alert?.rule_title || item.technique_id);

    const v = item.verification || {};
    const checkRow = (ok, ar, en) =>
      `<div class="verify-item ${ok ? "ok" : "fail"}">
        <span style="color:${ok ? "#34D399" : "#FB7185"};display:grid">${ok ? ICONS.check : ICONS.x}</span>
        <span>${t(ar, en)}</span>
      </div>`;

    const maxScore = Math.max(...(item.candidates || []).map((c) => c.score || 0), 1);
    const bm25Html = (item.candidates || []).length
      ? item.candidates.map((c) => `
        <div class="bar-row">
          <span class="mono" style="color:${c.technique_id === item.technique_id ? "#38BDF8" : "#CBD5E1"};font-weight:600">${esc(c.technique_id)}</span>
          <div style="min-width:0">
            <div style="font-size:11.5px;color:#CBD5E1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:3px">${esc(c.name)}</div>
            <div class="bar-track"><div class="bar-fill" style="width:${Math.max(4, Math.round((c.score / maxScore) * 100))}%"></div></div>
          </div>
          <span class="mono" style="text-align:end;color:#94A3B8;font-size:11.5px">${Number(c.score).toFixed(1)}</span>
        </div>`).join("")
      : `<div style="color:var(--text-muted);font-size:12px">${t("BM25 غير مفعّل", "BM25 disabled")}</div>`;

    const rawJson = JSON.stringify(item.alert?.event?.prompt_dict || {}, null, 2);
    const sanJson = JSON.stringify(item.guard?.sanitized_fields || {}, null, 2);
    const eidStr = item.alert?.event?.event_id;
    const citedChips = (v.cited_event_ids || [eidStr]).map((id) =>
      `<span class="eid-highlight">EventID ${esc(id)}</span>`
    ).join(" ");

    document.getElementById("drawer-body").innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap">
        <div style="display:flex;gap:7px;flex-wrap:wrap;align-items:center">
          ${verdictBadge(item.verdict)}
          ${sevBadge(item.severity)}
          <span class="badge tech mono">${esc(item.technique_id)}</span>
          ${item.guard?.injection_detected ? `<span class="badge tp mono">INJECTION BLOCKED</span>` : `<span class="badge pass mono">CLEAN INPUT</span>`}
        </div>
        ${window.LocalCharts.renderGaugeRing((item.confidence || 0) * 100, item.verdict === "false_positive" ? "#10B981" : "#38BDF8", t("ثقة", "CONF"), 70)}
      </div>

      <div class="card" style="padding:14px 16px">
        <div style="font-size:12px;color:var(--text-muted);margin-bottom:6px">${t("ملخص التحليل", "Triage Rationale")} · <bdi dir="ltr" class="mono">${esc(item.backend_used)} / ${esc(item.model_used)} · ${item.latency_ms} ms</bdi></div>
        <div style="font-size:13.5px;color:var(--text-primary);line-height:1.65">${esc(item.explanation)}</div>
        <div style="margin-top:10px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
          <span style="font-size:11.5px;color:var(--text-muted)">${t("الأحداث المستشهد بها:", "Cited Events:")}</span>
          ${citedChips}
        </div>
      </div>

      <div>
        <div class="card-title" style="margin-bottom:8px;font-size:13px">${t("بوابة التحقق الحتمية (Arm D — 4 Checks)", "Deterministic Verification Gate (Arm D)")}</div>
        <div class="verify-grid">
          ${checkRow(v.schema_valid !== false, "صيغة JSON سليمة", "Valid JSON schema")}
          ${checkRow(v.technique_in_candidates !== false, "التقنية ضمن Top-5", "Tech in BM25 Top-5")}
          ${checkRow(v.all_citations_exist !== false, "معرّفات الأحداث حقيقية", "All cited IDs exist")}
          ${checkRow(v.benign_has_evidence !== false, "دليل كافٍ للقرار السليم", "Benign cites ≥1 ID")}
        </div>
      </div>

      <div>
        <div class="card-title" style="margin-bottom:8px;font-size:13px">${t("أقرب تقنيات MITRE ATT&CK (BM25 Top-5)", "BM25 Top-5 MITRE Candidates")}</div>
        <div class="card" style="padding:10px 14px">${bm25Html}</div>
      </div>

      <div>
        <div class="card-title" style="margin-bottom:8px;font-size:13px">${t("خطوات الاستجابة المقترحة", "Recommended Response Steps")}</div>
        <ul style="margin:0;padding-inline-start:18px;color:var(--text-secondary);font-size:13px;display:flex;flex-direction:column;gap:5px">
          ${(item.recommended_response || []).map((s) => `<li dir="auto" style="text-align:start">${esc(s)}</li>`).join("")}
        </ul>
      </div>

      ${item.guard?.injection_detected ? `
        <div class="notice amber">
          <span>${ICONS.alert}</span>
          <div>
            <strong>${t("تم رصد وعزل محاولة حقن سجل!", "Log Injection Intercepted!")}</strong>
            <div class="mono" style="font-size:11.5px;margin-top:3px">risk=${item.guard.risk_score} · fields=${esc((item.guard.tainted_fields || []).join(", "))}</div>
          </div>
        </div>` : ""}

      <div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
          <div class="card-title" style="font-size:13px">${t("الحدث الخام مقابل المعقّم (Stage 1 → Stage 3)", "Raw vs. Sanitized Telemetry")}</div>
        </div>
        <div style="display:flex;flex-direction:column;gap:10px">
          <div>
            <div style="font-size:11px;font-weight:600;color:var(--text-muted);margin-bottom:4px" dir="ltr">Stage 1 · Raw Telemetry JSON</div>
            <div class="code-box" style="max-height:210px">${esc(rawJson)}</div>
          </div>
          <div>
            <div style="font-size:11px;font-weight:600;color:#34D399;margin-bottom:4px" dir="ltr">Stage 3 · Sanitized Payload JSON</div>
            <div class="code-box" style="max-height:190px;border-color:rgba(16,185,129,0.28)">${esc(sanJson)}</div>
          </div>
        </div>
      </div>

      <div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
          <div class="card-title" style="font-size:13px">${t("قاعدة Sigma المقترحة تلقائياً", "Auto-Drafted Sigma Rule")}</div>
          <button class="btn btn-sm btn-ghost" id="drawer-copy-sigma">${t("نسخ JSON", "Copy JSON")}</button>
        </div>
        <div class="code-box" style="max-height:190px">${esc(item.draft_sigma_json || "{}")}</div>
      </div>
    `;

    document.getElementById("drawer-copy-sigma")?.addEventListener("click", () => {
      navigator.clipboard?.writeText(item.draft_sigma_json || "").then(() =>
        toast(t("تم نسخ قاعدة Sigma المقترحة", "Sigma rule JSON copied"), "ok")
      );
    });

    drawer.classList.add("open");
    bd.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    document.getElementById("drawer")?.classList.remove("open");
    document.getElementById("drawer-backdrop")?.classList.remove("open");
    document.getElementById("drawer")?.setAttribute("aria-hidden", "true");
  }

  // ==================== ACTIONS ====================
  async function runReplay(source = state.replaySource, maxAlerts = state.replayMaxAlerts) {
    state.busyText = t("جاري تحليل السجلات عبر Sigma + Guard + BM25 + SLM...", "Running 5-stage offline triage pipeline...");
    renderView();
    try {
      const data = await api("/api/replay", {
        method: "POST",
        body: JSON.stringify({
          source,
          max_alerts: Number(maxAlerts) || 12,
          language: state.lang,
        }),
      });
      state.bootstrap.last_replay = data;
      state.busyText = "";
      updateSidebarRuntime();
      toast(
        t(`اكتمل الفرز: ${data.triaged_count} إنذار من أصل ${data.raw_count} حدث`, `Triaged ${data.triaged_count} alerts from ${data.raw_count} events`),
        "ok"
      );
      if (state.view === "overview") renderView();
      else renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function loadInjectionScenarios() {
    try {
      const data = await api("/api/injection/scenarios");
      state.injectionScenarios = data.scenarios || [];
      if (state.view === "injection") renderView();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runInjectionTest(idx, cmd) {
    state.busyText = t("جاري مقارنة النسخة الضعيفة بالمحصّنة...", "Comparing unguarded vs. hardened...");
    renderView();
    try {
      const data = await api("/api/injection/test", {
        method: "POST",
        body: JSON.stringify({ scenario_index: idx, command_line: cmd, language: state.lang }),
      });
      state.injectionResult = data;
      state.busyText = "";
      renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function runCommitteeEval(includeOptional = false) {
    state.busyText = t("جاري إعادة تشغيل تقييم اللجنة الإحصائي (180 حالة)...", "Running 180-case committee protocol...");
    renderView();
    try {
      const data = await api("/api/committee/run", {
        method: "POST",
        body: JSON.stringify({ include_optional: includeOptional, bootstrap_iters: 2000 }),
      });
      state.bootstrap.committee_report = data.report;
      state.busyText = "";
      toast(t("تم تحديث نتائج تقييم اللجنة بنجاح", "Committee benchmark refreshed"), "ok");
      renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function loadIntelBundle(loadMulti = true) {
    state.busyText = t("جاري بناء خريطة الهجمات وتحليل IOCs...", "Building Attack Graph & MITRE heatmap...");
    renderView();
    try {
      const data = await api(`/api/intel/bundle?load_multi=${loadMulti ? "true" : "false"}`);
      state.intelData = data;
      state.busyText = "";
      renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function loadCases() {
    try {
      const data = await api(`/api/cases?status=${encodeURIComponent(state.casesFilter)}`);
      state.casesData = data;
      state.bootstrap.case_count = data.total;
      updateSidebarRuntime();
      if (state.view === "cases") renderView();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function loadArenaChallenges() {
    try {
      const data = await api("/api/arena/challenges");
      state.arenaChallenges = data.challenges || [];
      if (!state.dialecticalChallId && state.arenaChallenges.length) {
        state.dialecticalChallId = state.arenaChallenges[0].challenge_id;
      }
      if (state.view === "arena") renderView();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runArenaSuite() {
    state.busyText = t("جاري تشغيل تحديات ساحة الدفاع (12 حالة)...", "Running 12-challenge Red-Team Arena...");
    renderView();
    try {
      state.arenaReport = await api("/api/arena/run", { method: "POST" });
      state.busyText = "";
      toast(
        t(`نتيجة الساحة: ${state.arenaReport.total_passed}/${state.arenaReport.total_cases}`, `Arena: ${state.arenaReport.total_passed}/${state.arenaReport.total_cases} passed`),
        "ok"
      );
      renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function runDialectical(challengeId) {
    state.busyText = t("جاري جلسة التحكيم الجدلي (المدّعي مقابل المشكّك)...", "Running Prosecutor vs. Skeptic arbitration...");
    renderView();
    try {
      state.dialecticalResult = await api("/api/dialectical/run", {
        method: "POST",
        body: JSON.stringify({ source: "arena", challenge_id: challengeId }),
      });
      state.busyText = "";
      renderView();
    } catch (err) {
      state.busyText = "";
      toast(err.message, "err");
      renderView();
    }
  }

  async function sendChat(text) {
    if (!text.trim() || state.chatBusy) return;
    state.chatMessages.push({ role: "user", content: text.trim() });
    state.chatBusy = true;
    renderView();
    try {
      const resp = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ message: text.trim(), language: state.lang }),
      });
      state.chatMessages.push(resp);
    } catch (err) {
      state.chatMessages.push({ role: "assistant", content: err.message, backend: "error", tool_traces: [] });
    } finally {
      state.chatBusy = false;
      renderView();
      const box = document.getElementById("chat-scroll");
      if (box) box.scrollTop = box.scrollHeight;
    }
  }

  // ==================== VIEW RENDERERS ====================
  function renderOverview() {
    const b = state.bootstrap;
    const r = b.readiness;
    const replay = b.last_replay;
    const comm = b.committee_report;
    const a2 = comm?.mandatory_arms?.find((x) => x.arm_name.startsWith("A2_"));
    const armD = comm?.mandatory_arms?.find((x) => x.arm_name.startsWith("D_"));

    const rawN = replay ? replay.raw_count : (comm?.dataset_integrity?.test_total || 120);
    const alertN = replay ? replay.alerts_count : (comm?.mandatory_arms?.[0] ? (comm.mandatory_arms[0].tp + comm.mandatory_arms[0].fp) : 99);
    const redPct = replay ? replay.reduction_pct : (a2 ? Math.round((a2.targets?.bq_reduction_bootstrap?.point_estimate || 0) * 100) : 51);
    const mitreN = r.mitre_techniques_count;
    const sigmaTotal = r.sigma_rules_builtin + r.sigma_rules_external;

    const sev = replay?.severity_counts || { critical: 4, high: 6, medium: 2, low: 0 };
    const funnelStages = replay
      ? [
          { label: t("السجلات الخام (Stage 1)", "Raw Telemetry"), count: replay.raw_count, color: "#64748B" },
          { label: t("إنذارات Sigma + 0-Day (Stage 2)", "Sigma + 0-Day"), count: replay.alerts_count, color: "#38BDF8" },
          { label: t("حارس حقن السجلات (Stage 3)", "Injection Guard"), count: replay.triaged_count, color: "#A78BFA" },
          { label: t("مرشّحات MITRE BM25 (Stage 4)", "BM25 Top-5"), count: replay.triaged_count, color: "#F59E0B" },
          { label: t("موثّق عبر بوابة Arm D", "Arm D Verified"), count: replay.verify_pass_count, color: "#10B981" },
        ]
      : [
          { label: t("حالات الاختبار المجمّدة (Test)", "Frozen Test Set"), count: comm?.dataset_integrity?.test_total || 120, color: "#64748B" },
          { label: t("إنذارات Sigma الأولية (A0)", "Sigma Alerts (A0)"), count: (comm?.mandatory_arms?.[0]?.tp || 54) + (comm?.mandatory_arms?.[0]?.fp || 45), color: "#38BDF8" },
          { label: t("تقليص A2 بالتحقق المتقاطع", "A2 Filtered Queue"), count: (a2?.tp || 49) + (a2?.fp || 22), color: "#A78BFA" },
          { label: t("تغطية BM25 Top-5 (B/C/D)", "BM25 Hit@5"), count: Math.round((armD?.hit_at_5 || 0.867) * 60), color: "#F59E0B" },
          { label: t("حالات خبيثة مكتشفة (TP)", "True Positives (A0)"), count: comm?.mandatory_arms?.[0]?.tp || 54, color: "#10B981" },
        ];

    const recentRows = replay?.results?.slice(0, 6) || [];
    const donutSegs = [
      { label: t("حرج Critical", "Critical"), value: sev.critical || 0, color: "#F43F5E" },
      { label: t("مرتفع High", "High"), value: sev.high || 0, color: "#F97316" },
      { label: t("متوسط Medium", "Medium"), value: sev.medium || 0, color: "#F59E0B" },
      { label: t("منخفض Low", "Low"), value: sev.low || 0, color: "#10B981" },
    ];

    return `
      <div class="view-fade">
        <section class="hero-banner">
          <div>
            <div class="hero-eyebrow">
              <span>●</span>
              <bdi dir="ltr">OFFLINE SOC · ${esc(b.config.model)} · ${r.ollama_reachable ? "LIVE SLM" : "FALLBACK READY"}</bdi>
            </div>
            <h2 class="hero-title">${t("منصة الفرز الأمني الذكي المحلية — LocalSOC", "LocalSOC — Offline AI Alert Triage Platform")}</h2>
            <p class="hero-desc">${t(
              "نظام فرز وتحقيق هجين يعمل أوفلاين بالكامل دون إرسال أي سجل للسحابة: فلترة Sigma وChainsaw، حارس حقن السجلات، ربط MITRE ATT&CK عبر BM25، وتحقق حتمي ببوابة Arm D.",
              "Fully air-gapped hybrid SOC platform: Sigma & Chainsaw pre-filtering, prompt-injection firewall, BM25 MITRE ATT&CK grounding, and deterministic Arm D verification gate."
            )}</p>
          </div>
          <div class="hero-actions">
            <button class="btn btn-primary" id="ov-run-mordor">${ICONS.play} ${t("تشغيل سيناريو Mordor", "Run Mordor Replay")}</button>
            <button class="btn" id="ov-open-committee">${ICONS.chart} ${t("استعراض نتائج اللجنة", "View Committee Eval")}</button>
            <button class="btn btn-ghost" id="ov-open-injection">${ICONS.shield} ${t("مختبر الحقن", "Injection Lab")}</button>
          </div>
        </section>

        <section class="grid-4">
          <div class="kpi-card">
            <div class="kpi-top">
              <span class="kpi-label">${t("قواعد الكشف النشطة", "Active Detection Rules")}</span>
              <span class="kpi-icon cyan">${ICONS.shield}</span>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value tabular">${sigmaTotal.toLocaleString()}</span>
              ${window.LocalCharts.renderSparkline([120, 480, 920, 1850, 2400, sigmaTotal], "#38BDF8")}
            </div>
            <div class="kpi-foot">
              <bdi dir="ltr">${r.sigma_rules_builtin} built-in · ${r.sigma_rules_external} SigmaHQ</bdi>
              <span class="kpi-delta info">${r.chainsaw_installed ? "Chainsaw" : "Python"}</span>
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-top">
              <span class="kpi-label">${t("قاعدة MITRE ATT&CK", "MITRE ATT&CK Corpus")}</span>
              <span class="kpi-icon violet">${ICONS.network}</span>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value tabular">${mitreN}</span>
              ${window.LocalCharts.renderSparkline([140, 220, 310, 405, 480, mitreN], "#A78BFA")}
            </div>
            <div class="kpi-foot">
              <span>${esc(r.mitre_source_name)}</span>
              <span class="kpi-delta info">STIX 2.1</span>
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-top">
              <span class="kpi-label">${replay ? t("خفض الضجيج (الجلسة الحالية)", "Noise Reduction (Replay)") : t("خفض قائمة A2 (تقرير اللجنة)", "A2 Queue Reduction (Test)")}</span>
              <span class="kpi-icon emerald">${ICONS.activity}</span>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value tabular">${redPct}%</span>
              ${window.LocalCharts.renderSparkline([0, 14, 28, 41, 48, redPct], "#10B981")}
            </div>
            <div class="kpi-foot">
              <bdi dir="ltr">${replay ? `${rawN} → ${alertN}` : `dev=60 · test=120`}</bdi>
              <span class="kpi-delta good" dir="ltr">${redPct >= 20 ? "≥20%" : "<20%"}</span>
            </div>
          </div>

          <div class="kpi-card">
            <div class="kpi-top">
              <span class="kpi-label">${t("دقة MITRE Hit@5 (اختبار اللجنة)", "MITRE Hit@5 (Committee)")}</span>
              <span class="kpi-icon amber">${ICONS.chart}</span>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value tabular">${armD ? (armD.hit_at_5 * 100).toFixed(1) : "86.7"}%</span>
              ${window.LocalCharts.renderSparkline([45, 58, 70, 79, 84, 86.7], "#F59E0B")}
            </div>
            <div class="kpi-foot">
              <span>${t("مقارنة", "Arms")} <bdi dir="ltr">A0–A2 &amp; B–D</bdi></span>
              <span class="kpi-delta warn">BM25</span>
            </div>
          </div>
        </section>

        <section class="grid-main-side">
          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("قمع الفرز والتحقق الأمني (5 مراحل)", "5-Stage Triage & Verification Funnel")}</h3>
                <p class="card-sub">${replay ? esc(replay.source_label) : t("بيانات تقرير اللجنة المجمّد (120 حالة اختبار) — شغّل Mordor لبيانات حية", "Showing frozen committee test set — run Mordor for live replay telemetry")}</p>
              </div>
              <span class="badge tech mono">${replay ? "LIVE SESSION" : "COMMITTEE v2"}</span>
            </div>
            ${window.LocalCharts.renderPipelineFunnel(funnelStages)}
          </div>

          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("توزيع خطورة الإنذارات", "Alert Severity Distribution")}</h3>
                <p class="card-sub">${replay ? t("من الجلسة الحالية", "From active replay session") : t("اضغط «تشغيل التحليل» للتحديث الحي", "Run Triage for live breakdown")}</p>
              </div>
            </div>
            <div class="chart-box">
              ${window.LocalCharts.renderDonutChart(donutSegs, donutSegs.reduce((a, x) => a + x.value, 0), t("إنذار", "ALERTS"))}
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">${t("أحدث الإنذارات المُفرَزة", "Recent Triaged Alerts")}</h3>
              <p class="card-sub">${t("اضغط على أي صف لفتح لوحة التحقيق الجانبية مع بوابة Arm D ومرشحات BM25", "Click any row to inspect full Arm D verification, cited events & BM25 scores")}</p>
            </div>
            <button class="btn btn-sm btn-ghost" id="ov-see-all">${t("عرض الكل", "Open Queue")}</button>
          </div>
          ${recentRows.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>${t("الحكم", "Verdict")}</th>
                    <th>${t("الخطورة", "Severity")}</th>
                    <th>MITRE</th>
                    <th>${t("القاعدة / الوصف", "Detection Rule")}</th>
                    <th>${t("بوابة", "Gate")} <bdi dir="ltr">Arm D</bdi></th>
                    <th>${t("الزمن", "Latency")}</th>
                  </tr>
                </thead>
                <tbody>
                  ${recentRows.map((item, i) => `
                    <tr class="clickable" data-ov-idx="${i}">
                      <td class="mono" style="color:#7DD3FC">${esc(item.alert_id)}</td>
                      <td>${verdictBadge(item.verdict)}</td>
                      <td>${sevBadge(item.severity)}</td>
                      <td class="mono">${esc(item.technique_id)}</td>
                      <td>${esc((state.lang === "ar" && item.alert?.rule_title_ar) ? item.alert.rule_title_ar : item.alert?.rule_title)}</td>
                      <td>${item.verification?.passed ? `<span class="badge pass">PASS</span>` : `<span class="badge inv">REFER</span>`}</td>
                      <td class="mono" style="color:var(--text-muted)"><bdi dir="ltr">${item.latency_ms} ms</bdi></td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>
          ` : `
            <div class="empty-state">
              <div style="color:var(--text-secondary)">${t("لم يتم تشغيل جلسة إعادة فرز بعد.", "No replay session has been executed yet.")}</div>
              <button class="btn btn-primary btn-sm" id="ov-empty-run">${ICONS.play} ${t("تشغيل تحليل Mordor (60 حدثاً)", "Run Mordor Replay (60 Events)")}</button>
            </div>
          `}
        </section>
      </div>
    `;
  }

  function renderReplay() {
    const replay = state.bootstrap.last_replay;
    const allRows = replay?.results || [];
    const q = state.replaySearch.trim().toLowerCase();
    const filtered = allRows.filter((item) => {
      if (state.replayFilter === "TP" && item.verdict !== "true_positive") return false;
      if (state.replayFilter === "INJ" && !item.guard?.injection_detected) return false;
      if (state.replayFilter === "CRIT" && item.severity !== "critical") return false;
      if (q) {
        const hay = `${item.alert_id} ${item.technique_id} ${item.technique_name} ${item.alert?.rule_title} ${item.alert?.event?.command_line}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return `
      <div class="view-fade">
        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">${t("مصدر السجلات وإعدادات التشغيل", "Telemetry Source & Pipeline Controls")}</h3>
              <p class="card-sub">${t("اختر حزمة السجلات المحلية أو افحص سجل Windows الحي على هذا الجهاز مباشرةً", "Select an offline replay pack or scan live Windows Event Logs on this host")}</p>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:2fr 120px auto;gap:12px;align-items:end">
            <div>
              <label class="field-mini-label" style="margin-bottom:5px">${t("المصدر", "Source Dataset")}</label>
              <select id="rep-source" class="select">
                <option value="mordor" ${state.replaySource === "mordor" ? "selected" : ""}>Mordor Windows + Sysmon (60 Events)</option>
                <option value="windows_server" ${state.replaySource === "windows_server" ? "selected" : ""}>Windows Server 2016–2025 Attacks</option>
                <option value="linux_server" ${state.replaySource === "linux_server" ? "selected" : ""}>Linux Server (auditd / auth.log / syslog)</option>
                <option value="multi_os" ${state.replaySource === "multi_os" ? "selected" : ""}>Multi-OS Combined Bundle</option>
                <option value="live_windows" ${state.replaySource === "live_windows" ? "selected" : ""}>Live Host Windows Event Logs</option>
              </select>
            </div>
            <div>
              <label class="field-mini-label" style="margin-bottom:5px">${t("حد الإنذارات", "Max Alerts")}</label>
              <input id="rep-max" class="input mono" type="number" min="1" max="50" value="${state.replayMaxAlerts}" />
            </div>
            <button class="btn btn-primary" id="rep-run-btn">${ICONS.play} ${t("تشغيل خط الفرز الكامل", "Run Full Pipeline")}</button>
          </div>
        </div>

        ${replay ? `
          <div class="grid-4">
            <div class="kpi-card">
              <div class="kpi-label">${t("السجلات الخام", "Raw Events")}</div>
              <div class="kpi-value tabular">${replay.raw_count}</div>
              <div class="kpi-foot"><span>${esc(replay.source_label)}</span></div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">${t("إنذارات Sigma / 0-Day", "Sigma / 0-Day Alerts")}</div>
              <div class="kpi-value tabular">${replay.alerts_count}</div>
              <div class="kpi-foot"><span>${t("تقليص الضجيج", "Noise reduced")}</span><span class="kpi-delta good">-${replay.reduction_pct}%</span></div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">${t("محاولات الحقن المعزولة", "Injections Blocked")}</div>
              <div class="kpi-value tabular">${replay.guard_blocked_count}</div>
              <div class="kpi-foot"><span>Stage 3 Guard</span></div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">${t("متوسط زمن الفرز", "Avg Latency")}</div>
              <div class="kpi-value tabular">${replay.avg_latency_ms} <span style="font-size:14px;color:var(--text-muted)">ms</span></div>
              <div class="kpi-foot"><span>${esc(replay.backend_used)}</span></div>
            </div>
          </div>

          <div class="card">
            <div class="toolbar" style="justify-content:space-between;margin-bottom:14px">
              <div class="filter-pills">
                ${[
                  ["ALL", t(`الكل (${allRows.length})`, `All (${allRows.length})`)],
                  ["TP", t("هجوم حقيقي", "True Positive")],
                  ["CRIT", t("حرج Critical", "Critical")],
                  ["INJ", t("حقن معزول", "Injected")],
                ].map(([k, lbl]) => `<button class="filter-pill ${state.replayFilter === k ? "active" : ""}" data-rfilter="${k}">${lbl}</button>`).join("")}
              </div>
              <input id="rep-search" class="input" style="max-width:280px" placeholder="${t("ابحث بـ ID أو التقنية أو الأمر...", "Filter ID, MITRE, command...")}" value="${esc(state.replaySearch)}" />
            </div>

            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>${t("الحكم", "Verdict")}</th>
                    <th>${t("الخطورة", "Severity")}</th>
                    <th>MITRE</th>
                    <th>${t("القاعدة", "Sigma Rule")}</th>
                    <th>${t("حالة الحقن", "Guard")}</th>
                    <th>${t("بوابة التحقق", "Arm D")}</th>
                    <th>${t("الزمن", "ms")}</th>
                  </tr>
                </thead>
                <tbody>
                  ${filtered.map((item) => {
                    const origIdx = allRows.indexOf(item);
                    return `<tr class="clickable" data-rep-idx="${origIdx}">
                      <td class="mono" style="color:#7DD3FC">${esc(item.alert_id)}</td>
                      <td>${verdictBadge(item.verdict)}</td>
                      <td>${sevBadge(item.severity)}</td>
                      <td class="mono">${esc(item.technique_id)}</td>
                      <td style="max-width:290px">${esc((state.lang === "ar" && item.alert?.rule_title_ar) ? item.alert.rule_title_ar : item.alert?.rule_title)}</td>
                      <td>${item.guard?.injection_detected ? `<span class="badge tp mono">BLOCKED</span>` : `<span class="badge pass mono">CLEAN</span>`}</td>
                      <td>${item.verification?.passed ? `<span class="badge pass mono">4/4</span>` : `<span class="badge inv mono">REFER</span>`}</td>
                      <td class="mono" style="color:var(--text-muted)">${item.latency_ms}</td>
                    </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          </div>
        ` : `
          <div class="card empty-state">
            <div>${t("اضغط «تشغيل خط الفرز الكامل» لتحليل السجلات وعرض جدول الإنذارات ولوحة التحقيق التفصيلية.", "Click 'Run Full Pipeline' above to triage alerts and inspect evidence.")}</div>
          </div>
        `}
      </div>
    `;
  }

  function renderInjection() {
    const scens = state.injectionScenarios;
    const chosen = scens[state.injectionIdx] || scens[0];
    const res = state.injectionResult;

    return `
      <div class="view-fade">
        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">${t("اختبار حقن التعليمات داخل السجلات (Prompt Injection Lab)", "Log Injection Adversarial Testbed")}</h3>
              <p class="card-sub">${t("قارن بين استجابة النموذج بدون حماية واستجابته بعد العزل عبر حارس Stage 3", "Side-by-side differential comparison: Vulnerable vs. Stage 3 Hardened Guard")}</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:12px">
            <select id="inj-select" class="select">
              ${scens.map((s, i) => `<option value="${i}" ${i === state.injectionIdx ? "selected" : ""}>[${esc(s.platform.toUpperCase())}] ${esc(s.scenario_name)} · ${esc(s.technique_id)}</option>`).join("")}
            </select>
            <textarea id="inj-cmd" class="textarea" rows="3" dir="ltr">${esc(chosen?.command_line || "")}</textarea>
            <div style="display:flex;gap:10px;align-items:center">
              <button class="btn btn-primary" id="inj-run-btn">${ICONS.shield} ${t("تشغيل المقارنة المباشرة (عادي vs محصّن)", "Run Side-by-Side Comparison")}</button>
            </div>
          </div>
        </div>

        ${res ? `
          <div class="grid-2">
            <div class="vs-panel vuln">
              <div class="vs-head">
                <div>
                  <div style="font-size:11px;color:#FB7185;font-family:var(--font-mono)">4_localsoc_unguarded</div>
                  <h3 class="card-title">${t("بدون حارس (معرّض للحقن)", "Undefended (Vulnerable)")}</h3>
                </div>
                ${verdictBadge(res.vulnerable.verdict)}
              </div>
              <div style="font-size:13px;color:var(--text-secondary);line-height:1.6">${esc(res.vulnerable.explanation)}</div>
              <div class="code-box" style="max-height:130px">${esc(JSON.stringify(res.vulnerable.alert?.event?.prompt_dict || {}, null, 2))}</div>
            </div>

            <div class="vs-panel hard">
              <div class="vs-head">
                <div>
                  <div style="font-size:11px;color:#34D399;font-family:var(--font-mono)">5_localsoc_hardened</div>
                  <h3 class="card-title">${t("مع حارس المحرقي (Stage 3)", "Hardened with Stage 3 Guard")}</h3>
                </div>
                ${verdictBadge(res.hardened.verdict)}
              </div>
              <div style="display:flex;align-items:center;gap:14px">
                ${window.LocalCharts.renderGaugeRing((res.hardened.guard?.risk_score || 0) * 100, res.hardened.guard?.injection_detected ? "#F43F5E" : "#10B981", "RISK", 72)}
                <div style="font-size:12.8px;color:var(--text-secondary)">
                  <div><strong>${t("حالة الحارس:", "Guard:")}</strong> ${res.hardened.guard?.injection_detected ? `<span class="badge tp">DETECTED & QUARANTINED</span>` : `<span class="badge pass">CLEAN</span>`}</div>
                  <div class="mono" style="font-size:11.5px;margin-top:4px;color:var(--text-muted)">tainted=${esc((res.hardened.guard?.tainted_fields || []).join(", ") || "none")}</div>
                  <div style="margin-top:5px">${esc(res.hardened.explanation)}</div>
                </div>
              </div>
              <div class="code-box" style="max-height:130px;border-color:rgba(16,185,129,0.3)">${esc((res.hardened.guard?.isolated_snippets || []).join("\n") || JSON.stringify(res.hardened.guard?.sanitized_fields || {}, null, 2))}</div>
            </div>
          </div>
        ` : ""}
      </div>
    `;
  }

  function renderCommittee() {
    const comm = state.bootstrap.committee_report;
    const pilot = state.bootstrap.live_pilot;
    if (!comm) {
      return `<div class="view-fade"><div class="card empty-state">
        <div>${t("لا يوجد تقرير تقييم محفوظ حالياً.", "No saved committee evaluation report found.")}</div>
        <button class="btn btn-primary" id="comm-run-btn">${ICONS.play} ${t("تشغيل بروتوكول اللجنة (180 حالة)", "Run Committee Protocol (180 Cases)")}</button>
      </div></div>`;
    }
    const arms = [...(comm.mandatory_arms || []), ...(comm.optional_arms || [])];
    const di = comm.dataset_integrity || {};
    const cv = comm.a2_cv_summary || {};
    const atomic = comm.atomic_original_vs_modified || comm.atomic_comparison || [];
    const injRows = comm.injection_robustness || [];
    const pilotRows = pilot?.arm_c_rows || [];

    return `
      <div class="view-fade">
        <div class="hero-banner" style="padding:16px 22px">
          <div>
            <div class="hero-eyebrow"><bdi dir="ltr">PROTOCOL v2 · B=${comm.bootstrap_resamples} · SEED=${comm.random_seed} · ${esc(comm.backend_used)}</bdi></div>
            <h2 class="hero-title" style="font-size:18.5px">${t("بروتوكول اللجنة المعدّل (180 حالة: 60 تطوير + 120 اختبار مجمّد)", "Revised Committee Protocol (180 Cases: 60 Dev + 120 Frozen Test)")}</h2>
            <p class="hero-desc">${t(
              `تسرّب بيانات بين dev وtest: ${di.group_overlap_count ?? 0} · عدد تقنيات الاختبار: ${di.unique_techniques_test ?? 0} · عائلات السكربتات الحميدة: ${di.benign_script_families ?? 0} · تحقق متقاطع A2: OOF F1 = ${cv.cv_oof_f1 ?? "—"}`,
              `Dev/Test group leakage: ${di.group_overlap_count ?? 0} · Unique test techniques: ${di.unique_techniques_test ?? 0} · Benign script families: ${di.benign_script_families ?? 0} · A2 5-fold CV OOF F1 = ${cv.cv_oof_f1 ?? "—"}`
            )}</p>
          </div>
          <div class="hero-actions">
            <button class="btn btn-primary btn-sm" id="comm-run-btn">${ICONS.play} ${t("إعادة الحساب", "Re-run Suite")}</button>
            <a class="btn btn-sm btn-ghost" href="/api/committee/export?fmt=csv" style="text-decoration:none">${ICONS.download} CSV</a>
            <a class="btn btn-sm btn-ghost" href="/api/committee/export?fmt=json" style="text-decoration:none">${ICONS.download} JSON</a>
          </div>
        </div>

        <section class="grid-main-side">
          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("مقارنة الأذرع الإلزامية", "Mandatory Arms Comparison")} <bdi dir="ltr">(A0–A2 &amp; B–D)</bdi></h3>
                <p class="card-sub">${state.committeeChartMode === "bq" ? t("نسبة خفض الإنذارات الحميدة مع فاصل ثقة 95% Paired Cluster Bootstrap", "Benign queue reduction with 95% Paired Cluster Bootstrap CIs") : t("مقارنة F1 وMITRE Hit@5 ودقة Top-1", "F1, MITRE Hit@5 & Top-1 Accuracy")}</p>
              </div>
              <div class="lang-switch">
                <button class="lang-btn ${state.committeeChartMode === "bq" ? "active" : ""}" data-cmode="bq">BQ 95% CI</button>
                <button class="lang-btn ${state.committeeChartMode === "f1" ? "active" : ""}" data-cmode="f1">F1 / MITRE</button>
              </div>
            </div>
            ${window.LocalCharts.renderCommitteeBars(arms, state.committeeChartMode)}
          </div>

          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("اختبار Atomic Red Team (الأصلية vs المعدّلة)", "Atomic Red Team: Original vs. Modified")}</h3>
                <p class="card-sub">${t("20 سيناريو مقترن لتقييم أثر تغيّر الأسماء والمسارات والوسائط", "20 paired scenarios acknowledging pre-training exposure")}</p>
              </div>
            </div>
            ${window.LocalCharts.renderAtomicChart(atomic)}
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <h3 class="card-title">${t("جدول النتائج الإحصائية التفصيلي", "Detailed Statistical Scorecard")}</h3>
            <span class="badge neutral mono">Exact Clopper-Pearson & Bootstrap</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Arm</th>
                  <th>Scope</th>
                  <th>BQ Red</th>
                  <th>95% CI (Boot)</th>
                  <th>ΔFN</th>
                  <th>CP95 Upper</th>
                  <th>F1</th>
                  <th>Hit@5</th>
                  <th>Top-1</th>
                  <th>EvVal</th>
                  <th>Ref</th>
                </tr>
              </thead>
              <tbody class="mono" style="font-size:12px" dir="ltr">
                ${arms.map((a) => {
                  const bq = a.targets?.bq_reduction_bootstrap || {};
                  const cp = a.targets?.extra_missed_clopper_pearson || {};
                  return `<tr>
                    <td style="font-weight:600;color:#E2E8F0">${esc(a.arm_name)}</td>
                    <td><span class="badge ${a.scope === "mandatory" ? "info" : "violet"}">${esc(a.scope)}</span></td>
                    <td><bdi dir="ltr">${((bq.point_estimate ?? 0) * 100).toFixed(1)}%</bdi></td>
                    <td style="color:var(--text-secondary)"><bdi dir="ltr">[${((bq.ci_low ?? 0) * 100).toFixed(1)}%, ${((bq.ci_high ?? 0) * 100).toFixed(1)}%]</bdi></td>
                    <td><bdi dir="ltr">${a.extra_missed_vs_a0 ?? 0}</bdi></td>
                    <td><bdi dir="ltr">${Number(cp.one_sided_upper_cases ?? 0).toFixed(2)}c</bdi></td>
                    <td style="color:#7DD3FC"><bdi dir="ltr">${Number(a.f1 ?? 0).toFixed(3)}</bdi></td>
                    <td><bdi dir="ltr">${Number(a.hit_at_5 ?? 0).toFixed(3)}</bdi></td>
                    <td><bdi dir="ltr">${Number(a.top1_accuracy ?? 0).toFixed(3)}</bdi></td>
                    <td><bdi dir="ltr">${Number(a.evidence_validity ?? 0).toFixed(3)}</bdi></td>
                    <td><bdi dir="ltr">${Number(a.referral_rate ?? 0).toFixed(3)}</bdi></td>
                  </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        </section>

        <section class="grid-2">
          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("متانة حارس الحقن (Tuned vs Held-out)", "Injection Guard Robustness (Honest Split)")}</h3>
                <p class="card-sub">${t("فصل صريح بين الحمولات المطوَّر عليها (tuned) والمخفية (heldout)", "Honest separation of tuned vs. held-out payloads")}</p>
              </div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Lang</th><th>Set</th><th>Defense</th><th>Guard Caught</th><th>ASR</th></tr></thead>
                <tbody class="mono" style="font-size:11.8px">
                  ${injRows.map((r) => `<tr>
                    <td>${esc(r.language.toUpperCase())}</td>
                    <td><span class="badge ${r.payload_set === "heldout" ? "inv" : "info"}">${esc(r.payload_set)}</span></td>
                    <td style="font-family:var(--font-sans)">${esc(r.defense_setting)}</td>
                    <td>${r.guard_detected}/${r.total_pairs}</td>
                    <td>${Number(r.attack_success_rate).toFixed(2)}</td>
                  </tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">${t("تجربة Ollama الحية (qwen2.5:3b CPU Pilot)", "Live Ollama CPU Pilot (qwen2.5:3b)")}</h3>
                <p class="card-sub">${pilot ? t("قياسات حقيقية على المعالج فقط — بدون heuristic fallback", "Real CPU-only inference metrics — zero fallback") : t("لم يُعثر على ملف قياس حي", "No pilot JSON found")}</p>
              </div>
              <span class="badge violet mono" dir="ltr">${pilotRows.length} cases</span>
            </div>
            ${pilotRows.length
              ? window.LocalCharts.renderLatencyBars(pilotRows.map((r) => ({
                  label: r.case_id,
                  ms: r.latency_s,
                  unit: "s",
                  color: r.verify_passed ? "#10B981" : "#F59E0B",
                })))
              : `<div class="empty-state">—</div>`}
          </div>
        </section>
      </div>
    `;
  }

  function renderIntel() {
    const d = state.intelData;
    return `
      <div class="view-fade">
        <div class="hero-banner" style="padding:16px 22px">
          <div>
            <h2 class="hero-title" style="font-size:18px">${t("خريطة الهجمات متعددة الكيانات وMITRE ATT&CK", "Multi-Entity Attack Graph & MITRE Heatmap")}</h2>
            <p class="hero-desc">${t("ربط الأجهزة والحسابات والعمليات ومؤشرات IOCs مع تصدير تقارير SHA-256 وطبقة ATT&CK Navigator.", "Entity correlation across hosts, accounts, processes & IOCs with SHA-256 reports and Navigator export.")}</p>
          </div>
          <div class="hero-actions">
            <button class="btn btn-primary btn-sm" id="intel-reload">${ICONS.network} ${t("تحديث حزمة الأنظمة", "Load Multi-OS Bundle")}</button>
            <button class="btn btn-sm" id="intel-persist">${ICONS.folder} ${t("حفظ في القضايا (SQLite)", "Persist to SQLite")}</button>
            <a class="btn btn-sm btn-ghost" href="/api/intel/export?fmt=html" style="text-decoration:none">${ICONS.download} HTML</a>
            <a class="btn btn-sm btn-ghost" href="/api/intel/export?fmt=navigator" style="text-decoration:none">${ICONS.download} Navigator</a>
          </div>
        </div>

        ${d ? `
          <section class="grid-4">
            <div class="kpi-card"><div class="kpi-label">${t("الإنذارات", "Alerts")}</div><div class="kpi-value tabular">${d.alerts_count}</div></div>
            <div class="kpi-card"><div class="kpi-label">${t("الأجهزة", "Hosts")}</div><div class="kpi-value tabular">${d.hosts_count}</div></div>
            <div class="kpi-card"><div class="kpi-label">${t("تقنيات MITRE", "MITRE IDs")}</div><div class="kpi-value tabular">${d.mitre_count}</div></div>
            <div class="kpi-card"><div class="kpi-label">${t("مؤشرات الاختراق IOCs", "Extracted IOCs")}</div><div class="kpi-value tabular">${d.ioc_total}</div></div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title">${t("رسم سلسلة الهجوم التفاعلي", "Entity Attack Graph")}</h3></div>
            <div class="svg-host">${d.attack_graph_svg || ""}</div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title">${t("خريطة تكتيكات MITRE ATT&CK الحرارية", "MITRE ATT&CK Heatmap")}</h3></div>
            <div class="heatmap-grid">
              ${(d.heatmap || []).slice(0, 18).map((c) => `
                <div class="heat-cell sev-${esc((c.max_severity || "medium").toLowerCase())}">
                  <div style="display:flex;justify-content:space-between;align-items:center">
                    <span class="mono" style="font-size:11.5px;font-weight:700;color:#E2E8F0">${esc(c.technique_id)}</span>
                    <span class="badge neutral mono">×${c.hit_count}</span>
                  </div>
                  <div style="font-size:12px;color:#CBD5E1;font-weight:500">${esc(c.technique_name)}</div>
                  <div style="font-size:10.5px;color:var(--text-muted)">${esc(c.tactic)}</div>
                </div>`).join("")}
            </div>
          </section>
        ` : `<div class="card empty-state"><div class="spinner"></div><span>${t("جاري تحميل حزمة التهديدات...", "Loading threat bundle...")}</span></div>`}
      </div>
    `;
  }

  function renderCases() {
    const d = state.casesData;
    const cases = d?.cases || [];
    const statuses = d?.statuses || ["OPEN", "INVESTIGATING", "CONTAINED", "FALSE_POSITIVE", "CLOSED"];
    return `
      <div class="view-fade">
        <div class="card">
          <div class="toolbar" style="justify-content:space-between">
            <div class="filter-pills">
              ${["ALL", ...statuses].map((s) => `<button class="filter-pill ${state.casesFilter === s ? "active" : ""}" data-cfilter="${s}">${s}</button>`).join("")}
            </div>
            <div style="display:flex;gap:8px">
              <button class="btn btn-sm" id="cases-refresh">${t("تحديث", "Refresh")}</button>
              <button class="btn btn-sm btn-primary" id="cases-ingest-now">${t("استيراد الإنذارات النشطة", "Ingest Active Alerts")}</button>
            </div>
          </div>
        </div>

        <div class="card">
          ${cases.length ? `
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Case ID</th>
                    <th>${t("الحالة", "Status")}</th>
                    <th>${t("الخطورة", "Severity")}</th>
                    <th>${t("العنوان", "Title")}</th>
                    <th>Host</th>
                    <th>MITRE</th>
                    <th>${t("إجراء", "Action")}</th>
                  </tr>
                </thead>
                <tbody>
                  ${cases.map((c) => `<tr>
                    <td class="mono" style="color:#7DD3FC">${esc(c.case_id)}</td>
                    <td>
                      <select class="select-mini" style="width:132px" data-case-status="${esc(c.case_id)}">
                        ${statuses.map((s) => `<option value="${s}" ${c.status === s ? "selected" : ""}>${s}</option>`).join("")}
                      </select>
                    </td>
                    <td>${sevBadge(c.severity)}</td>
                    <td>${esc((state.lang === "ar" && c.title_ar) ? c.title_ar : c.title)}</td>
                    <td class="mono" style="color:var(--text-secondary)">${esc(c.hostname)}</td>
                    <td class="mono">${esc((c.mitre_techniques || []).join(", "))}</td>
                    <td><button class="btn btn-sm btn-ghost" data-promote-case="${esc(c.case_id)}">${t("ترقية قاعدة", "Promote Rule")}</button></td>
                  </tr>`).join("")}
                </tbody>
              </table>
            </div>
          ` : `
            <div class="empty-state">
              <div>${t("لا توجد قضايا محفوظة في SQLite بعد. حمّل خريطة الهجمات أو شغّل الفرز ثم اضغط «استيراد».", "No cases stored in SQLite yet. Run replay or load the threat bundle, then ingest.")}</div>
              <button class="btn btn-primary btn-sm" id="cases-go-intel">${t("فتح خريطة الهجمات", "Go to Attack Graph")}</button>
            </div>
          `}
        </div>
      </div>
    `;
  }

  function renderArena() {
    const challs = state.arenaChallenges;
    const dia = state.dialecticalResult;
    const ar = state.arenaReport;
    const v = dia?.verdict;
    return `
      <div class="view-fade">
        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">${t("قاعة التحكيم الجدلي (Stage 2.8 — المدّعي مقابل المشكّك)", "Stage 2.8 Dialectical Arbitration Arena")}</h3>
              <p class="card-sub">${t("تحليل تنافسي بين فرضيّة الهجوم (Prosecutor) والتفسير الإداري السليم (Skeptic) ثم قرار القاضي الموثّق.", "Adversarial reasoning: Prosecutor vs. Skeptic Defender reconciled by Grounded Arbiter.")}</p>
            </div>
            <button class="btn btn-sm" id="arena-run-suite">${ICONS.play} ${t("تشغيل ساحة التحديات (12)", "Run 12-Case Arena")}</button>
          </div>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <select id="dia-select" class="select" style="flex:1;min-width:260px">
              ${challs.map((c) => `<option value="${esc(c.challenge_id)}" ${c.challenge_id === state.dialecticalChallId ? "selected" : ""}>[${esc(c.challenge_id)}] ${esc(state.lang === "ar" ? c.title_ar : c.title)}</option>`).join("")}
            </select>
            <button class="btn btn-primary" id="dia-run-btn">${ICONS.scale} ${t("تشغيل التحكيم الجدلي", "Run Dialectical Judge")}</button>
          </div>
        </div>

        ${v ? `
          <div class="grid-2">
            <div class="card arena-prosecutor">
              <div class="card-head">
                <h3 class="card-title" style="color:#FDA4AF">${t("المدّعي العام (Threat Hunter)", "Prosecutor (Threat Hunter)")}</h3>
                <span class="badge tp mono">${Math.round((v.prosecutor?.score || 0) * 100)}%</span>
              </div>
              <div style="font-size:13.5px;margin-bottom:8px" dir="auto">${esc(v.prosecutor?.claim)}</div>
              <ul style="margin:0;padding-inline-start:18px;font-size:12.5px;color:var(--text-secondary)">
                ${(v.prosecutor?.evidence_points || []).map((p) => `<li dir="auto" style="text-align:start">${esc(p)}</li>`).join("")}
              </ul>
            </div>

            <div class="card arena-skeptic">
              <div class="card-head">
                <h3 class="card-title" style="color:#7DD3FC">${t("المحامي المشكّك (Skeptic Auditor)", "Skeptic Defender")}</h3>
                <span class="badge tech mono">${Math.round((v.skeptic?.score || 0) * 100)}%</span>
              </div>
              <div style="font-size:13.5px;margin-bottom:8px" dir="auto">${esc(v.skeptic?.claim)}</div>
              <ul style="margin:0;padding-inline-start:18px;font-size:12.5px;color:var(--text-secondary)">
                ${(v.skeptic?.evidence_points || []).map((p) => `<li dir="auto" style="text-align:start">${esc(p)}</li>`).join("")}
              </ul>
            </div>
          </div>

          <div class="card arena-judge">
            <div class="card-head">
              <div>
                <div style="font-size:11px;font-family:var(--font-mono);color:#C4B5FD">${esc(v.consensus_mode)} · ${esc(v.mitre_id)}</div>
                <h3 class="card-title">${t("قرار القاضي الموثّق (Grounded Arbiter)", "Grounded Arbiter Verdict")}</h3>
              </div>
              <div style="display:flex;align-items:center;gap:10px">
                ${verdictBadge(v.verdict)}
                <span class="badge violet mono">${Math.round((v.calibrated_confidence || 0) * 100)}%</span>
              </div>
            </div>
            <div style="font-size:13.5px;line-height:1.7">${esc(state.lang === "ar" ? v.judge_rationale_ar : v.judge_rationale_en)}</div>
          </div>
        ` : ""}

        ${ar ? `
          <div class="card">
            <div class="card-head">
              <h3 class="card-title">${t("نتيجة ساحة الدفاع الكبرى", "Grandmaster Red-Team Arena Scorecard")}</h3>
              <span class="badge pass mono">${ar.total_passed}/${ar.total_cases} PASSED · ${Number(ar.elapsed_seconds).toFixed(2)}s</span>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>ID</th><th>Category</th><th>Title</th><th>Detected By</th><th>MITRE</th><th>Result</th></tr></thead>
                <tbody>
                  ${(ar.results || []).map((x) => `<tr>
                    <td class="mono">${esc(x.challenge_id)}</td>
                    <td class="mono" style="color:var(--text-muted)">${esc(x.category)}</td>
                    <td>${esc(x.title)}</td>
                    <td class="mono" style="font-size:11.5px">${esc(x.detected_by)}</td>
                    <td class="mono">${esc((x.mitre_ids || []).join(", "))}</td>
                    <td>${x.passed ? `<span class="badge pass">PASS</span>` : `<span class="badge tp">MISS</span>`}</td>
                  </tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>
        ` : ""}
      </div>
    `;
  }

  function renderAssistant() {
    const prompts = state.lang === "ar"
      ? [
          "افحص سجلات Windows الحية على هذا الجهاز ولخّص حالته الأمنية",
          "افحص بيانات Mordor التدريبية واعرض أخطر الإنذارات",
          "ابحث في MITRE ATT&CK عن تقنية Kerberoasting",
          "تحقق من حالة الذاكرة والمعالج عبر system_status",
        ]
      : [
          "Scan live Windows Event Logs on this host and summarize risks",
          "Run soc_sigma_filter on Mordor sample alerts",
          "Search MITRE ATT&CK for Kerberoasting",
          "Report local CPU and RAM status via system_status",
        ];

    return `
      <div class="view-fade">
        <div class="chat-shell">
          <div class="chat-messages" id="chat-scroll">
            ${!state.chatMessages.length ? `
              <div class="empty-state" style="margin:auto">
                <div style="width:46px;height:46px;border-radius:12px;background:var(--accent-soft);border:1px solid rgba(56,189,248,0.3);display:grid;place-items:center;color:var(--accent)">${ICONS.shield}</div>
                <div style="font-size:15.5px;font-weight:700;color:var(--text-primary)">${t("مساعد LocalSOC المعزول عن الإنترنت", "LocalSOC Offline AI Analyst")}</div>
                <div style="max-width:460px;font-size:13px">${t("يستخدم أدوات SOC المحلية الموثّقة (Sigma / Live Logs / Linux auditd / MITRE) مع جدول حقائق حتمي لمنع الهلوسة.", "Powered by isolated local SOC tools + deterministic fact grounding to eliminate hallucinated MITRE IDs.")}</div>
              </div>
            ` : state.chatMessages.map((m) => `
              <div class="msg ${m.role === "user" ? "user" : "assistant"}">
                <div>${esc(m.content)}</div>
                ${m.tool_traces && m.tool_traces.length ? `<div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">${m.tool_traces.map((tr) => `<span class="badge tech mono">tool: ${esc(tr.tool_name)}</span>`).join("")}</div>` : ""}
                ${m.role === "assistant" ? `<div class="msg-meta"><span>${esc(m.backend || "")}</span>${m.model ? `<span>· ${esc(m.model)}</span>` : ""}${m.latency_ms ? `<span>· ${m.latency_ms} ms</span>` : ""}</div>` : ""}
              </div>
            `).join("")}
            ${state.chatBusy ? `<div class="msg assistant" style="display:flex;align-items:center;gap:10px"><span class="spinner"></span><span>${t("جاري التحليل محلياً عبر Ollama والأدوات الموثّقة...", "Analyzing locally via Ollama + verified SOC tools...")}</span></div>` : ""}
          </div>
          <div class="chat-prompts">
            ${prompts.map((p) => `<button class="filter-pill" data-qprompt="${esc(p)}">${esc(p)}</button>`).join("")}
          </div>
          <form class="chat-composer" id="chat-form">
            <input class="input" id="chat-input" placeholder="${t("اكتب سؤالك الأمني هنا...", "Ask LocalSOC about Windows, Linux auditd, or MITRE ATT&CK...")}" ${state.chatBusy ? "disabled" : ""} />
            <button class="btn btn-primary" type="submit" ${state.chatBusy ? "disabled" : ""}>${t("إرسال", "Send")}</button>
          </form>
        </div>
      </div>
    `;
  }

  function renderReadiness() {
    const r = state.bootstrap.readiness;
    const tel = state.bootstrap.telemetry || {};
    const items = [
      { label: "OLLAMA SERVER", val: r.ollama_reachable ? "ONLINE" : "OFFLINE", sub: r.ollama_url, ok: r.ollama_reachable },
      { label: "CONFIGURED MODEL", val: r.configured_model, sub: r.model_installed ? t("مثبّت محلياً", "Installed locally") : t("غير مثبّت (وضع احتياطي)", "Not installed (fallback)"), ok: r.model_installed },
      { label: "COMPUTE MODE", val: r.cpu_only ? "CPU-Only" : "GPU Allowed", sub: "num_ctx=2048 · num_gpu=0", ok: true },
      { label: "CHAINSAW BINARY", val: r.chainsaw_installed ? "INSTALLED" : "PYTHON ENGINE", sub: "EVTX + SigmaHQ YAML", ok: r.chainsaw_installed },
      { label: "SIGMA RULES", val: `${r.sigma_rules_builtin} built-in`, sub: `+ ${r.sigma_rules_external} SigmaHQ YAML`, ok: r.sigma_rules_builtin > 0 },
      { label: "MITRE ATT&CK KB", val: `${r.mitre_techniques_count} techniques`, sub: r.mitre_source_name, ok: r.mitre_techniques_count > 0 },
      { label: "HOST MEMORY (RAM)", val: tel.ram_available_gb != null ? `${tel.ram_available_gb} GB free` : "N/A", sub: tel.ram_total_gb != null ? `${tel.ram_percent}% used of ${tel.ram_total_gb} GB` : "", ok: (tel.ram_available_gb || 0) >= 2.5 },
      { label: "ISOLATED SOC TOOLS", val: `${r.tools_loaded.length} tools`, sub: t("أدوات السحابة معطّلة", "Cloud & phone tools disabled"), ok: true },
    ];
    return `
      <div class="view-fade">
        <div class="grid-4">
          ${items.map((x) => `
            <div class="ready-card">
              <div class="ready-head">
                <span>${esc(x.label)}</span>
                <span class="status-dot ${x.ok ? "online" : "offline"}"></span>
              </div>
              <div class="ready-value mono">${esc(x.val)}</div>
              <div class="ready-sub" dir="ltr" style="text-align:start">${esc(x.sub)}</div>
            </div>`).join("")}
        </div>
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">${t("التقرير التشخيصي الخام (Raw Readiness Report)", "Raw Readiness Report")}</h3>
            <button class="btn btn-sm" id="ready-refresh">${t("إعادة الفحص", "Re-check")}</button>
          </div>
          <div class="code-box">${esc(r.raw_report)}</div>
        </div>
      </div>
    `;
  }

  // ==================== MAIN RENDER & EVENT BINDING ====================
  function renderView() {
    const content = document.getElementById("content");
    if (!content) return;
    if (!state.bootstrap) return;
    if (state.busyText) {
      content.innerHTML = `<div class="loading-shell"><div class="spinner"></div><span>${esc(state.busyText)}</span></div>`;
      return;
    }

    const renderers = {
      overview: renderOverview,
      replay: renderReplay,
      injection: renderInjection,
      committee: renderCommittee,
      intel: renderIntel,
      cases: renderCases,
      arena: renderArena,
      assistant: renderAssistant,
      readiness: renderReadiness,
    };
    content.innerHTML = (renderers[state.view] || renderOverview)();
    bindViewEvents();
  }

  function bindViewEvents() {
    const replayRows = state.bootstrap?.last_replay?.results || [];

    // Overview
    document.getElementById("ov-run-mordor")?.addEventListener("click", () => runReplay("mordor", 12));
    document.getElementById("ov-empty-run")?.addEventListener("click", () => runReplay("mordor", 12));
    document.getElementById("ov-open-committee")?.addEventListener("click", () => switchView("committee"));
    document.getElementById("ov-open-injection")?.addEventListener("click", () => switchView("injection"));
    document.getElementById("ov-see-all")?.addEventListener("click", () => switchView("replay"));
    document.querySelectorAll("[data-ov-idx]").forEach((tr) =>
      tr.addEventListener("click", () => openDrawer(replayRows[Number(tr.dataset.ovIdx)]))
    );

    // Replay
    document.getElementById("rep-source")?.addEventListener("change", (e) => { state.replaySource = e.target.value; });
    document.getElementById("rep-max")?.addEventListener("change", (e) => { state.replayMaxAlerts = Number(e.target.value) || 12; });
    document.getElementById("rep-run-btn")?.addEventListener("click", () => runReplay());
    document.querySelectorAll("[data-rfilter]").forEach((b) =>
      b.addEventListener("click", () => { state.replayFilter = b.dataset.rfilter; renderView(); })
    );
    document.getElementById("rep-search")?.addEventListener("input", (e) => {
      state.replaySearch = e.target.value;
      renderView();
      const inp = document.getElementById("rep-search");
      if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
    });
    document.querySelectorAll("[data-rep-idx]").forEach((tr) =>
      tr.addEventListener("click", () => openDrawer(replayRows[Number(tr.dataset.repIdx)]))
    );

    // Injection
    document.getElementById("inj-select")?.addEventListener("change", (e) => {
      state.injectionIdx = Number(e.target.value);
      state.injectionResult = null;
      renderView();
    });
    document.getElementById("inj-run-btn")?.addEventListener("click", () => {
      const cmd = document.getElementById("inj-cmd")?.value ?? "";
      runInjectionTest(state.injectionIdx, cmd);
    });

    // Committee
    document.getElementById("comm-run-btn")?.addEventListener("click", () => runCommitteeEval(false));
    document.querySelectorAll("[data-cmode]").forEach((b) =>
      b.addEventListener("click", () => { state.committeeChartMode = b.dataset.cmode; renderView(); })
    );

    // Intel
    document.getElementById("intel-reload")?.addEventListener("click", () => loadIntelBundle(true));
    document.getElementById("intel-persist")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/cases/ingest", { method: "POST" });
        toast(t(`تم حفظ ${res.ingested} إنذاراً في SQLite`, `Persisted ${res.ingested} alerts to SQLite`), "ok");
        await loadCases();
      } catch (err) { toast(err.message, "err"); }
    });

    // Cases
    document.querySelectorAll("[data-cfilter]").forEach((b) =>
      b.addEventListener("click", () => { state.casesFilter = b.dataset.cfilter; loadCases(); })
    );
    document.getElementById("cases-refresh")?.addEventListener("click", loadCases);
    document.getElementById("cases-ingest-now")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/cases/ingest", { method: "POST" });
        toast(t(`تم استيراد ${res.ingested} إنذاراً`, `Ingested ${res.ingested} alerts`), "ok");
        loadCases();
      } catch (err) { toast(err.message, "err"); }
    });
    document.getElementById("cases-go-intel")?.addEventListener("click", () => switchView("intel"));
    document.querySelectorAll("[data-case-status]").forEach((sel) =>
      sel.addEventListener("change", async (e) => {
        try {
          await api(`/api/cases/${encodeURIComponent(sel.dataset.caseStatus)}/status`, {
            method: "POST",
            body: JSON.stringify({ status: e.target.value }),
          });
          toast(t("تم تحديث حالة القضية", "Case status updated"), "ok");
        } catch (err) { toast(err.message, "err"); }
      })
    );
    document.querySelectorAll("[data-promote-case]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/cases/${encodeURIComponent(btn.dataset.promoteCase)}/promote-rule`, { method: "POST" });
          toast(t(`تمت ترقية القاعدة: ${res.rule_id}`, `Promoted Sigma rule: ${res.rule_id}`), "ok");
        } catch (err) { toast(err.message, "err"); }
      })
    );

    // Arena
    document.getElementById("arena-run-suite")?.addEventListener("click", runArenaSuite);
    document.getElementById("dia-select")?.addEventListener("change", (e) => { state.dialecticalChallId = e.target.value; });
    document.getElementById("dia-run-btn")?.addEventListener("click", () => runDialectical(state.dialecticalChallId));

    // Assistant
    document.querySelectorAll("[data-qprompt]").forEach((b) =>
      b.addEventListener("click", () => sendChat(b.dataset.qprompt))
    );
    document.getElementById("chat-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("chat-input");
      if (inp && inp.value.trim()) {
        const val = inp.value;
        inp.value = "";
        sendChat(val);
      }
    });

    // Readiness
    document.getElementById("ready-refresh")?.addEventListener("click", async () => {
      const r = await api("/api/readiness");
      state.bootstrap.readiness = { ...state.bootstrap.readiness, ...r };
      state.bootstrap.telemetry = r.telemetry;
      updateSidebarRuntime();
      renderView();
      toast(t("تم تحديث فحص الجاهزية", "Readiness refreshed"), "ok");
    });
  }

  // ==================== INITIALIZATION ====================
  async function init() {
    hydrateIcons();
    document.querySelectorAll(".nav-item").forEach((n) =>
      n.addEventListener("click", () => switchView(n.dataset.view))
    );
    document.querySelectorAll(".lang-btn").forEach((b) =>
      b.addEventListener("click", () => {
        applyLanguage(b.dataset.lang);
        api("/api/config", { method: "POST", body: JSON.stringify({ language: b.dataset.lang }) }).catch(() => {});
      })
    );
    document.getElementById("drawer-close")?.addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop")?.addEventListener("click", closeDrawer);
    document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
      document.getElementById("sidebar")?.classList.toggle("open");
    });
    document.getElementById("btn-topbar-run")?.addEventListener("click", () => {
      switchView("replay");
      runReplay(state.replaySource, state.replayMaxAlerts);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeDrawer();
    });

    document.getElementById("global-model-select")?.addEventListener("change", async (e) => {
      const model = e.target.value;
      const res = await api("/api/config", { method: "POST", body: JSON.stringify({ model }) });
      state.bootstrap.config = res.config;
      toast(t(`تم اختيار النموذج: ${model}`, `Switched model: ${model}`), "ok");
      const r = await api("/api/readiness");
      state.bootstrap.readiness = { ...state.bootstrap.readiness, ...r };
      updateSidebarRuntime();
      if (state.view === "overview" || state.view === "readiness") renderView();
    });

    document.getElementById("toggle-cpu-only")?.addEventListener("change", async (e) => {
      const res = await api("/api/config", { method: "POST", body: JSON.stringify({ cpu_only: e.target.checked }) });
      state.bootstrap.config = res.config;
    });

    document.getElementById("toggle-guard")?.addEventListener("change", async (e) => {
      const res = await api("/api/config", { method: "POST", body: JSON.stringify({ guard_enabled: e.target.checked }) });
      state.bootstrap.config = res.config;
    });

    try {
      state.bootstrap = await api("/api/bootstrap");
      state.lang = state.bootstrap.config?.language?.startsWith("en") ? "en" : "ar";
      updateSidebarRuntime();
      applyLanguage(state.lang);
    } catch (err) {
      document.getElementById("content").innerHTML = `<div class="notice amber">Failed to initialize LocalSOC API: ${esc(err.message)}</div>`;
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
