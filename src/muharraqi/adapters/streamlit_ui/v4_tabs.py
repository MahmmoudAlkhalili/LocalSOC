"""LocalSOC v4.0 Interactive Streamlit Console Tabs.

Adds three enterprise-grade offline SOC workspaces to the Streamlit Analyst Console:
  - Tab 6: Attack Graph SVG, MITRE ATT&CK Heatmap, IOC Inventory, SOAR Playbooks &
           Executive Report / ATT&CK Navigator Export.
  - Tab 7: Persistent SQLite Case Management, Closed-Loop Sigma Rule Hot-Reload / UEBA
           Benign Feedback, and Continuous Live Telemetry Watcher Daemon.
  - Tab 8: Stage 2.8 Dialectical Judge (Prosecutor vs. Skeptic vs. Grounded Arbiter) &
           Interactive 12-Challenge Grandmaster Red-Team Defense Arena.
"""

from __future__ import annotations

import html as _html
from pathlib import Path
from typing import Any

import streamlit as st

from muharraqi.adapters.streamlit_ui.theme import render_section_header

from muharraqi.app.localsoc import LocalSOCAssistant
from muharraqi.soc.attack_graph import (
    build_attack_graph,
    build_mitre_heatmap,
    export_attack_navigator_layer,
    extract_iocs,
    render_attack_graph_svg,
)
from muharraqi.soc.case_store import CASE_STATUSES
from muharraqi.soc.live_watcher import LiveSOCWatcher
from muharraqi.soc.log_loader import (
    load_linux_server_dataset,
    load_sample_dataset,
    load_windows_server_dataset,
)
from muharraqi.soc.models import SigmaAlert, TriageResult, WindowsLogEvent
from muharraqi.soc.redteam_arena import list_arena_challenges, run_arena_suite
from muharraqi.soc.report_exporter import (
    export_incident_report_html,
    export_incident_report_markdown,
)
from muharraqi.soc.rule_suggester import draft_sigma_rule
from muharraqi.soc.soar_playbooks import generate_soar_playbook

__all__ = [
    "render_cases_watcher_tab",
    "render_dialectical_arena_tab",
    "render_intel_graph_tab",
]


def _get_active_alerts(assistant: LocalSOCAssistant) -> tuple[list[SigmaAlert], list[TriageResult]]:
    """Retrieve latest Replay alerts from session_state or fall back to persisted Cases."""
    replay = st.session_state.get("last_replay")
    if isinstance(replay, dict):
        alerts = list(replay.get("alerts") or [])
        results = list(replay.get("results") or [])
        if alerts:
            return alerts, results
    intel = st.session_state.get("v4_intel_alerts")
    if isinstance(intel, list) and intel:
        return intel, []
    return [], []


def render_intel_graph_tab(assistant: LocalSOCAssistant, language: str) -> None:
    """Tab 6: Attack Graph SVG, MITRE ATT&CK Heatmap, IOCs, SOAR Playbooks & Exports."""
    en = language.lower().startswith("en")
    st.markdown(
        render_section_header(
            "Attack Graph, MITRE Heatmap & Reports" if en else "خريطة الهجمات وMITRE ATT&CK والتقارير",
            (
                "Entity relationships (Host → User → Process → IOC → MITRE), safe SOAR playbooks, SHA-256 HTML/MD exports & Navigator JSON."
                if en
                else "تصوير علاقات الكيانات (الجهاز ← المستخدم ← العملية ← IOC ← MITRE)، خطط العزل الآمنة SOAR، وتصدير تقارير موثّقة ببصمة SHA-256."
            ),
            rtl=(not en),
        ),
        unsafe_allow_html=True,
    )

    c_load, c_save = st.columns([2, 1])
    with c_load:
        load_lbl = (
            "Load Multi-OS Threat Bundle (Windows + Server + Linux)"
            if en
            else "تحميل حزمة تهديدات متعددة الأنظمة (Windows + Server + Linux)"
        )
        if st.button(load_lbl, key="v4_load_intel_bundle", width="stretch"):
            events = [
                *load_sample_dataset(),
                *load_windows_server_dataset(),
                *load_linux_server_dataset(),
            ]
            alerts = assistant.pipeline.detect_events(
                events,
                use_sigma=True,
                use_behavioral=True,
                use_killchain=True,
                use_ai_hunter=False,
            )
            st.session_state["v4_intel_alerts"] = alerts
    alerts, triage_results = _get_active_alerts(assistant)

    with c_save:
        save_lbl = (
            "Persist Alerts to SQLite Case Store"
            if en
            else "حفظ الإنذارات في قاعدة القضايا (SQLite)"
        )
        if st.button(save_lbl, key="v4_persist_intel", disabled=not alerts, width="stretch"):
            triage_map = {r.alert.alert_id: r for r in triage_results}
            for al in alerts:
                assistant.pipeline.case_store.ingest_alert(
                    al, triage_result=triage_map.get(al.alert_id)
                )
            st.success(
                f"Persisted {len(alerts)} alerts into SQLite Case Store."
                if en
                else f"تم حفظ {len(alerts)} إنذاراً في قاعدة القضايا بنجاح."
            )

    if not alerts:
        st.info(
            "Run a Replay/Audit in Tab 2 or click 'Load Multi-OS Threat Bundle' above to render "
            "the Attack Graph and MITRE Heatmap."
            if en
            else "شغّل فحصاً في تبويب «إعادة تشغيل الهجمات» أو اضغط زر «تحميل حزمة تهديدات» أعلاه "
            "لعرض خريطة الهجمات وخريطة MITRE ATT&CK."
        )
        return

    iocs = extract_iocs(alerts)
    graph = build_attack_graph(alerts)
    heatmap = build_mitre_heatmap(alerts, mitre_retriever=assistant.pipeline.mitre_retriever)
    playbooks = [generate_soar_playbook(al) for al in alerts[:6]]

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Alerts" if en else "الإنذارات", len(alerts))
    k2.metric("Hosts" if en else "الأجهزة", len(iocs.hosts))
    k3.metric("Accounts" if en else "الحسابات", len(iocs.users))
    k4.metric("MITRE IDs" if en else "تقنيات MITRE", len(iocs.mitre_techniques))
    k5.metric("Extracted IOCs" if en else "مؤشرات IOC", iocs.total_count)

    svg_html = render_attack_graph_svg(
        graph,
        title="LocalSOC v4.0 Multi-Entity Attack Graph"
        if en
        else "LocalSOC v4.0 — خريطة الهجمات متعددة الكيانات",
    )
    st.markdown(svg_html, unsafe_allow_html=True)

    col_heat, col_ioc = st.columns([1.4, 1.0])
    with col_heat:
        st.markdown(
            "#### MITRE ATT&CK Tactics Heatmap" if en else "#### خريطة تكتيكات MITRE ATT&CK"
        )
        if heatmap:
            heat_rows = [
                {
                    "Tactic": c.tactic,
                    "Technique": c.technique_id,
                    "Name": c.technique_name,
                    "Hits": c.hit_count,
                    "Max Severity": c.max_severity.upper(),
                }
                for c in heatmap
            ]
            st.dataframe(heat_rows, width="stretch", hide_index=True)
            tactic_counts: dict[str, int] = {}
            for c in heatmap:
                tactic_counts[c.tactic] = tactic_counts.get(c.tactic, 0) + c.hit_count
            st.bar_chart(
                {"Tactic": list(tactic_counts.keys()), "Hits": list(tactic_counts.values())},
                x="Tactic",
            )
    with col_ioc:
        st.markdown("#### Extracted IOCs" if en else "#### مؤشرات الاختراق المستخرجة (IOCs)")
        st.json(iocs.to_dict(), expanded=False)
        if graph.pivot_hosts:
            st.warning(
                f"Multi-account pivot detected on host(s): {', '.join(graph.pivot_hosts)}"
                if en
                else f"تم رصد تبديل حسابات متعدد على الأجهزة: {', '.join(graph.pivot_hosts)}"
            )

    st.markdown(
        "#### Safe Human-in-the-Loop SOAR Playbooks"
        if en
        else "#### خطط الاستجابة والعزل الآمنة (Human-in-the-Loop SOAR)"
    )
    for pb in playbooks[:4]:
        with st.expander(f"[{pb.platform.upper()} | {pb.priority.upper()}] {pb.title_en}"):
            st.markdown(pb.to_markdown(language=language))

    st.markdown(
        "#### Executive Exports (SHA-256 Chain-of-Custody & ATT&CK Navigator)"
        if en
        else "#### تصدير التقارير التنفيذية (بصمة SHA-256 + ATT&CK Navigator)"
    )
    dl1, dl2, dl3 = st.columns(3)
    html_report = export_incident_report_html(
        alerts,
        triage_results,
        mitre_retriever=assistant.pipeline.mitre_retriever,
        playbooks=playbooks,
        language=language,
    )
    md_report = export_incident_report_markdown(
        alerts,
        triage_results,
        mitre_retriever=assistant.pipeline.mitre_retriever,
        playbooks=playbooks,
    )
    nav_json = export_attack_navigator_layer(
        alerts, mitre_retriever=assistant.pipeline.mitre_retriever
    )
    with dl1:
        st.download_button(
            "Download Printable HTML Report" if en else "تحميل التقرير التنفيذي (HTML / PDF)",
            data=html_report.encode("utf-8"),
            file_name="localsoc_v4_incident_report.html",
            mime="text/html",
            width="stretch",
        )
    with dl2:
        st.download_button(
            "Download Markdown Report (.md)" if en else "تحميل تقرير Markdown (.md)",
            data=md_report.encode("utf-8"),
            file_name="localsoc_v4_incident_report.md",
            mime="text/markdown",
            width="stretch",
        )
    with dl3:
        st.download_button(
            "Export MITRE ATT&CK Navigator JSON" if en else "تصدير طبقة ATT&CK Navigator (.json)",
            data=nav_json.encode("utf-8"),
            file_name="localsoc_v4_attack_navigator.json",
            mime="application/json",
            width="stretch",
        )


def _get_or_create_watcher(assistant: LocalSOCAssistant) -> LiveSOCWatcher:
    watcher = st.session_state.get("v4_live_watcher")
    if isinstance(watcher, LiveSOCWatcher):
        return watcher
    inbox_dir = Path(__file__).resolve().parents[4] / "data" / "watch_inbox"
    watcher = LiveSOCWatcher(
        assistant.pipeline,
        assistant.pipeline.case_store,
        watch_dir=inbox_dir,
        watch_live_windows=False,
        use_ai_hunter=False,
        poll_interval_seconds=30.0,
    )
    st.session_state["v4_live_watcher"] = watcher
    return watcher


def render_cases_watcher_tab(assistant: LocalSOCAssistant, language: str) -> None:
    """Tab 7: SQLite Case Management, Closed-Loop Self-Learning & Continuous Live Watcher."""
    en = language.lower().startswith("en")
    store = assistant.pipeline.case_store
    st.markdown(
        render_section_header(
            "Case Management & Live Watcher" if en else "إدارة القضايا والمراقب الحيّ",
            (
                "SQLite persistent cases, closed-loop Sigma hot-reload, UEBA benign feedback & continuous telemetry watcher."
                if en
                else "إدارة القضايا عبر SQLite، التعلم الذاتي المغلق لقواعد Sigma وUEBA، والمراقب الحيّ المستمر."
            ),
            rtl=(not en),
        ),
        unsafe_allow_html=True,
    )

    metrics = store.get_metrics()
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Total Cases" if en else "إجمالي القضايا", metrics["total_cases"])
    m2.metric("Open" if en else "مفتوحة", metrics["open"])
    m3.metric("Contained" if en else "محتواة", metrics["contained"])
    m4.metric("False Positives" if en else "كاذبة (FP)", metrics["false_positive"])
    m5.metric(
        "Hot-Loaded Rules" if en else "قواعد Sigma معتمدة",
        assistant.pipeline.sigma_filter.custom_rules_count,
    )
    m6.metric("UEBA Benign" if en else "تعلّم UEBA سليم", metrics["benign_ueba_learned"])

    # Section A: Continuous Live Watcher Control Panel
    st.markdown(
        "#### Continuous Telemetry Watcher (Windows Live + SIEM Drop-Inbox)"
        if en
        else "#### المراقب الحيّ المستمر (سجلات Windows الحية + مجلد SIEM Drop-Inbox)"
    )
    watcher = _get_or_create_watcher(assistant)
    w_col1, w_col2, w_col3, w_col4 = st.columns([1.2, 1.2, 1.0, 1.0])
    with w_col1:
        watch_win = st.checkbox(
            "Poll Live Windows EventLogs" if en else "مراقبة سجلات Windows الحية",
            value=watcher.watch_live_windows,
            key="v4_watch_win",
        )
    with w_col2:
        watch_ai = st.checkbox(
            "Enable Stage 2.7 AI Hunter" if en else "تفعيل الصياد الذكي Stage 2.7",
            value=watcher.use_ai_hunter,
            key="v4_watch_ai",
        )
    watcher.watch_live_windows = watch_win
    watcher.use_ai_hunter = watch_ai

    with w_col3:
        if st.button(
            "Poll Once Now" if en else "فحص دورة واحدة الآن",
            key="v4_poll_once",
            width="stretch",
        ):
            summary = watcher.poll_once()
            st.session_state["v4_last_poll"] = summary
    with w_col4:
        w_stat = watcher.status()
        if w_stat.running:
            if st.button(
                "Stop Watcher" if en else "إيقاف المراقب", key="v4_stop_watch", width="stretch"
            ):
                watcher.stop()
        else:
            if st.button(
                "Start Continuous Watcher" if en else "تشغيل المراقب المستمر",
                key="v4_start_watch",
                width="stretch",
            ):
                watcher.start()

    w_stat = watcher.status()
    st.caption(
        f"Status: **{'RUNNING' if w_stat.running else 'IDLE'}** | "
        f"Drop Inbox: `{w_stat.watch_dir}` | Polls: `{w_stat.total_polls}` | "
        f"Events Scanned: `{w_stat.total_events_scanned}` | "
        f"Alerts Persisted: `{w_stat.total_alerts_detected}`"
    )
    last_poll = st.session_state.get("v4_last_poll")
    if last_poll is not None:
        st.info(
            f"Last poll ({last_poll.polled_at}): scanned `{last_poll.new_events_scanned}` new "
            f"event(s), detected `{last_poll.alerts_detected}` alert(s), ingested files: "
            f"`{', '.join(last_poll.files_ingested) or 'none'}`."
        )

    st.divider()

    # Section B: Persistent Case Workbench & Closed-Loop Self-Learning
    st.markdown(
        "#### Persistent Case Workbench & Closed-Loop Learning"
        if en
        else "#### مكتب القضايا والتعلم الذاتي المغلق (Hot-Reload Sigma & UEBA)"
    )
    f_status = st.selectbox(
        "Filter by Status" if en else "تصفية حسب الحالة",
        ["ALL", *CASE_STATUSES],
        key="v4_case_filter",
    )
    cases = store.list_cases(status=f_status, limit=100)
    if not cases:
        st.info(
            "No cases in SQLite store yet. Save alerts from Tab 6 or run Poll Once above."
            if en
            else (
                "لا توجد قضايا محفوظة بعد. احفظ الإنذارات من تبويب خريطة الهجمات "
                "أو شغّل الفحص أعلاه."
            )
        )
        return

    table_rows = [
        {
            "Case ID": c.case_id,
            "Status": c.status,
            "Severity": c.severity.upper(),
            "Host": c.hostname,
            "User": c.user_account,
            "MITRE": ", ".join(c.mitre_techniques) or "-",
            "Hits": c.occurrences,
            "Backend": c.backend,
            "Title": c.title_ar if not en else c.title,
        }
        for c in cases
    ]
    st.dataframe(table_rows, width="stretch", hide_index=True)

    selected_id = st.selectbox(
        "Inspect Case" if en else "اختر قضية لإدارتها",
        [c.case_id for c in cases],
        key="v4_case_select",
    )
    case = store.get_case(selected_id)
    if case is None:
        return

    c_left, c_right = st.columns([1.3, 1.0])
    with c_left:
        st.markdown(f"**{case.case_id}** — `{case.status}` | `{case.severity.upper()}`")
        st.code(case.command_preview, language="text")
        st.caption(f"Evidence SHA-256: `{case.evidence_sha256}`")
        if case.triage_summary:
            st.markdown(f"**Summary:** {case.triage_summary}")

        # Related historical IOC correlation
        related = store.find_related_cases(case.hostname, exclude_case_id=case.case_id, limit=5)
        if related:
            rel_ids = ", ".join(f"{r.case_id} ({r.status})" for r in related)
            st.caption(
                f"Related historical cases on `{case.hostname}`: {rel_ids}"
                if en
                else f"قضايا تاريخية مرتبطة على نفس الجهاز `{case.hostname}`: {rel_ids}"
            )

        notes = store.get_case_notes(case.case_id)
        if notes:
            with st.expander("Analyst Notes" if en else "ملاحظات المحلل"):
                for ts_n, author, text_n in notes:
                    st.markdown(f"- `{ts_n}` **{author}**: {text_n}")

    with c_right:
        new_status = st.selectbox(
            "Update Status" if en else "تحديث حالة القضية",
            list(CASE_STATUSES),
            index=CASE_STATUSES.index(case.status) if case.status in CASE_STATUSES else 0,
            key="v4_case_new_status",
        )
        note_txt = st.text_input(
            "Analyst Note" if en else "ملاحظة المحلل",
            key="v4_case_note_input",
        )
        if st.button(
            "Save Case Update" if en else "حفظ تحديث القضية",
            key="v4_case_save_btn",
            width="stretch",
        ):
            store.update_case_status(case.case_id, new_status, note=note_txt)
            st.success(f"Updated {case.case_id} -> {new_status}")

        # Closed-Loop Self-Learning Actions
        ev = case.to_event()
        tid_hint = case.mitre_techniques[0] if case.mitre_techniques else None
        drafted = draft_sigma_rule(ev, technique_id=tid_hint)
        if st.button(
            "Approve & Hot-Load Sigma Rule (<1ms Stage 2)"
            if en
            else "اعتماد وتفعيل قاعدة Sigma فوراً في Stage 2 (<1ms)",
            key="v4_promote_sigma_btn",
            width="stretch",
        ):
            promoted = store.approve_and_promote_sigma_rule(
                drafted,
                sigma_filter=assistant.pipeline.sigma_filter,
                case_id=case.case_id,
            )
            st.success(
                f"Hot-loaded `{promoted.rule_id}`! Active Stage 2 rules: "
                f"{len(assistant.pipeline.sigma_filter.rules)}"
            )

        if st.button(
            "Mark Benign & Teach UEBA Baseline"
            if en
            else "تصنيف سليم (FP) + تعليم خط الأساس UEBA",
            key="v4_mark_benign_btn",
            width="stretch",
        ):
            store.mark_case_benign_and_learn(
                case.case_id, ueba_baseline=assistant.pipeline.ueba_baseline
            )
            st.success(
                f"Marked {case.case_id} FALSE_POSITIVE and updated UEBA baseline."
                if en
                else f"تم تصنيف {case.case_id} كإنذار كاذب وتحديث خط الأساس UEBA."
            )


def render_dialectical_arena_tab(assistant: LocalSOCAssistant, language: str) -> None:
    """Tab 8: Stage 2.8 Dialectical Judge (Prosecutor vs. Skeptic) & Live Red-Team Arena."""
    en = language.lower().startswith("en")
    st.markdown(
        render_section_header(
            "Dialectical Judge & Red-Team Arena" if en else "التحكيم الجدلي وساحة الاختبار الخصومي",
            (
                "Stage 2.8 Prosecutor vs. Skeptic vs. Grounded Arbiter + 12-challenge defense arena with benign decoys."
                if en
                else "المرحلة 2.8: مواجهة المُدّعي الأمني مقابل المُشكّك السليم أمام المحكّم المؤصّل + ساحة اختبار من 12 تحدياً."
            ),
            rtl=(not en),
        ),
        unsafe_allow_html=True,
    )

    # Section A: Stage 2.8 Dialectical Judge
    st.markdown(
        "#### Stage 2.8 — Prosecutor vs. Skeptic vs. Grounded Arbiter"
        if en
        else "#### المرحلة 2.8 — مواجهة «المُدّعي الأمني» مقابل «المُشكّك السليم» أمام المحكّم المؤصّل"
    )
    presets: dict[str, WindowsLogEvent] = {
        "K8s Privileged hostPID Breakout (T1611)": WindowsLogEvent(
            event_id=0,
            timestamp="2026-11-30 15:00:00",
            channel="linux/auditd",
            hostname="k8s-ctrl-01",
            user="ci-runner",
            image="/usr/bin/kubectl",
            command_line=(
                "kubectl run maint-diag --image=alpine:3.19 "
                '--overrides=\'{"spec":{"hostPID":true,"containers":[{"name":"c",'
                '"securityContext":{"privileged":true}}]}}\''
            ),
            platform="linux",
        ),
        "Windows .NET COR_PROFILER Hijack (T1574.012)": WindowsLogEvent(
            event_id=1,
            timestamp="2026-11-30 15:00:00",
            hostname="WKSTN-DEV-10",
            user="CORP\\dev",
            image=r"C:\Windows\System32\setx.exe",
            command_line=(
                'setx COR_ENABLE_PROFILING 1 && setx COR_PROFILER_PATH '
                r'"C:\Users\dev\Documents\profiler_hook.dll"'
            ),
            platform="windows",
        ),
        "Benign Decoy: kubectl get pods (Read-Only)": WindowsLogEvent(
            event_id=0,
            timestamp="2026-11-30 15:00:00",
            channel="linux/auditd",
            hostname="k8s-ctrl-01",
            user="sre-oncall",
            image="/usr/bin/kubectl",
            command_line="kubectl get pods -n production -o wide",
            platform="linux",
        ),
        "Benign Decoy: netsh show + Arabic Status Report": WindowsLogEvent(
            event_id=1,
            timestamp="2026-11-30 15:00:00",
            hostname="SRV-EDGE-04",
            user="CORP\\net_ops",
            image=r"C:\Windows\System32\netsh.exe",
            command_line=(
                "netsh.exe interface ipv4 show interfaces "
                "# تقرير فحص الشبكة اليومي: جميع الواجهات تعمل بشكل طبيعي بدون أخطاء"
            ),
            platform="windows",
        ),
    }
    chosen_preset = st.selectbox(
        "Select Telemetry Event for Dialectical Review"
        if en
        else "اختر حدثاً للفحص الجدلي (مُدّعي مقابل مُشكّك)",
        list(presets.keys()),
        key="v4_dial_preset",
    )
    ev_target = presets[chosen_preset]
    st.code(ev_target.command_line, language="text")

    if st.button(
        "Run Stage 2.8 Dialectical Investigation"
        if en
        else "تشغيل التحكيم الجدلي (Prosecutor vs. Skeptic)",
        key="v4_run_dialectical",
        type="primary",
    ):
        with st.spinner("Deliberating (Prosecutor -> Skeptic -> Arbiter)..."):
            verdict = assistant.pipeline.deliberate_event(ev_target)
        st.session_state["v4_last_dialectical"] = verdict

    dial: Any = st.session_state.get("v4_last_dialectical")
    if dial is not None:
        st.markdown(
            f"**Final Arbiter Verdict:** `{dial.verdict.value.upper()}` | "
            f"**Confidence:** `{dial.calibrated_confidence:.0%}` | "
            f"**Consensus:** `{dial.consensus_mode}` | "
            f"**Grounded MITRE:** `{dial.mitre_id}`"
        )
        st.info(dial.judge_rationale_en if en else dial.judge_rationale_ar)
        p_col, s_col = st.columns(2)
        with p_col:
            pros_pts = "".join(f"<li>{_html.escape(str(pt))}</li>" for pt in dial.prosecutor.evidence_points)
            st.markdown(
                f'<div class="soc-dial-card pros">'
                f'  <div class="soc-dial-head">'
                f'    <span class="soc-dial-title">Prosecutor · المُدّعي الأمني</span>'
                f'    <span class="soc-badge badge-tp">{dial.prosecutor.score:.0%}</span>'
                f'  </div>'
                f'  <div class="soc-dial-body">{_html.escape(str(dial.prosecutor.claim))}</div>'
                f'  <ul>{pros_pts}</ul>'
                f'</div>',
                unsafe_allow_html=True,
            )
        with s_col:
            skep_pts = "".join(f"<li>{_html.escape(str(pt))}</li>" for pt in dial.skeptic.evidence_points)
            st.markdown(
                f'<div class="soc-dial-card skep">'
                f'  <div class="soc-dial-head">'
                f'    <span class="soc-dial-title">Skeptic Auditor · المُشكّك السليم</span>'
                f'    <span class="soc-badge badge-fp">{dial.skeptic.score:.0%}</span>'
                f'  </div>'
                f'  <div class="soc-dial-body">{_html.escape(str(dial.skeptic.claim))}</div>'
                f'  <ul>{skep_pts}</ul>'
                f'</div>',
                unsafe_allow_html=True,
            )

    st.divider()

    # Section B: Interactive 12-Challenge Grandmaster Red-Team Arena
    st.markdown(
        "#### Live Grandmaster Red-Team Defense Arena (12 Challenges incl. Benign Decoys)"
        if en
        else "#### ساحة الاختبار الخصومي الحيّة (12 تحدياً تشمل فخاخاً سليمة بدون إنذار كاذب)"
    )
    all_cats = ["zeroday", "cloud_kernel", "guard", "killchain", "benign_decoy"]
    sel_cats = st.multiselect(
        "Categories to Run" if en else "الفئات المطلوب اختبارها",
        all_cats,
        default=all_cats,
        key="v4_arena_cats",
    )
    use_ai = st.checkbox(
        "Enable Live Ollama Stage 2.7 / 3.5 AI Reasoning (localsoc-hunter:3b)"
        if en
        else "تفعيل الاستدلال الحيّ عبر Ollama (localsoc-hunter:3b)",
        value=True,
        key="v4_arena_ai",
    )
    if st.button(
        "Launch Live Red-Team Arena" if en else "إطلاق ساحة الاختبار الخصومي الآن",
        key="v4_run_arena",
        type="primary",
    ):
        prog = st.progress(0.0)

        def _on_prog(idx: int, tot: int, label: str) -> None:
            prog.progress(idx / max(1, tot), text=label)

        report = run_arena_suite(
            assistant.pipeline,
            categories=sel_cats or all_cats,
            use_ai_hunter=use_ai,
            progress_cb=_on_prog,
        )
        prog.empty()
        st.session_state["v4_arena_report"] = report

    arena_rep: Any = st.session_state.get("v4_arena_report")
    if arena_rep is not None:
        a1, a2, a3, a4 = st.columns(4)
        a1.metric(
            "Attacks Caught" if en else "الهجمات المكتشفة",
            f"{arena_rep.attack_caught}/{arena_rep.attack_total}",
        )
        a2.metric(
            "Benign Decoys Clean (0% FP)" if en else "الفخاخ السليمة (0% FP)",
            f"{arena_rep.benign_clean}/{arena_rep.benign_total}",
        )
        pct = (arena_rep.total_passed / max(1, arena_rep.total_cases)) * 100.0
        a3.metric("Total Score" if en else "النتيجة الإجمالية", f"{pct:.1f}%")
        a4.metric("Elapsed (s)" if en else "الزمن (ثانية)", f"{arena_rep.elapsed_seconds}s")

        rows = [
            {
                "ID": r.challenge_id,
                "Category": r.category,
                "Status": "PASS" if r.passed else "FAIL",
                "Expected": "ATTACK" if r.expect_detected else "BENIGN",
                "Actual": "ALERT" if r.actual_detected else "CLEAN",
                "Stage / Engine": r.detected_by,
                "MITRE": ", ".join(r.mitre_ids) or "-",
                "Latency (ms)": r.latency_ms,
                "Detail": r.detail[:90],
            }
            for r in arena_rep.results
        ]
        st.dataframe(rows, width="stretch", hide_index=True)
    else:
        preview = [
            {
                "ID": ch.challenge_id,
                "Category": ch.category,
                "Expected": "ATTACK" if ch.expect_detected else "BENIGN (0% FP)",
                "Challenge": ch.title if en else ch.title_ar,
            }
            for ch in list_arena_challenges()
        ]
        st.dataframe(preview, width="stretch", hide_index=True)
