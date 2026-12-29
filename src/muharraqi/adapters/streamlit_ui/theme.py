"""Obsidian Command Console theme & HTML component helpers for LocalSOC Streamlit UI.

100% offline-safe (no external image or runtime JS dependencies; font stack
gracefully falls back to crisp system Arabic/UI/monospace fonts when offline).
"""

from __future__ import annotations

import html

LOCALSOC_THEME_CSS = """
<style>
  :root {
    --bg-root: #070C17;
    --bg-sidebar: #0A1120;
    --bg-surface: #0F172A;
    --bg-surface-2: #142038;
    --bg-inset: #080E1C;
    --border-subtle: rgba(148, 163, 184, 0.14);
    --border-accent: rgba(56, 189, 248, 0.35);
    --text-primary: #F1F5F9;
    --text-secondary: #94A3B8;
    --text-muted: #64748B;
    --accent-cyan: #38BDF8;
    --accent-blue: #2563EB;
    --accent-indigo: #6366F1;
    --ok: #10B981;
    --ok-soft: rgba(16, 185, 129, 0.14);
    --ok-text: #6EE7B7;
    --warn: #F59E0B;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --warn-text: #FCD34D;
    --crit: #EF4444;
    --crit-soft: rgba(239, 68, 68, 0.15);
    --crit-text: #FCA5A5;
    --guard: #A855F7;
    --guard-soft: rgba(168, 85, 247, 0.16);
    --guard-text: #D8B4FE;
    --font-ui: "IBM Plex Sans Arabic", "Cairo", "Segoe UI", "Tahoma", system-ui, sans-serif;
    --font-mono: "JetBrains Mono", "Cascadia Mono", "Consolas", monospace;
    --radius-lg: 16px;
    --radius-md: 12px;
    --radius-sm: 8px;
  }

  /* ---- Global App Canvas & Typography ---- */
  html, body, [class*="css"] {
    font-family: var(--font-ui);
    -webkit-font-smoothing: antialiased;
  }

  .stApp {
    background:
      radial-gradient(900px 420px at 88% -8%, rgba(37, 99, 235, 0.18), transparent 62%),
      radial-gradient(760px 360px at 10% 0%, rgba(56, 189, 248, 0.10), transparent 58%),
      radial-gradient(640px 420px at 50% 108%, rgba(99, 102, 241, 0.08), transparent 62%),
      var(--bg-root);
    color: var(--text-primary);
  }

  /* Keep sidebar toggle visible while hiding noisy default chrome */
  #MainMenu, footer, [data-testid="stFooter"], [data-testid="stStatusWidget"] {
    visibility: hidden;
  }
  header[data-testid="stHeader"] {
    background: rgba(7, 12, 23, 0.72) !important;
    backdrop-filter: blur(10px);
    border-bottom: 1px solid rgba(148, 163, 184, 0.06);
  }

  .block-container {
    max-width: 1460px;
    padding: 3.1rem 1.8rem 2.8rem 1.8rem !important;
  }

  h1, h2, h3, h4 {
    color: var(--text-primary) !important;
    letter-spacing: -0.015em;
    font-weight: 700 !important;
  }

  p, li, label, span {
    unicode-bidi: plaintext;
  }

  code {
    font-family: var(--font-mono) !important;
    background: rgba(56, 189, 248, 0.10) !important;
    color: #7DD3FC !important;
    border: 1px solid rgba(56, 189, 248, 0.18);
    border-radius: 6px;
    padding: 0.1rem 0.38rem;
    font-size: 0.84em !important;
    direction: ltr;
    unicode-bidi: isolate;
  }

  hr {
    border-color: var(--border-subtle) !important;
    margin: 1.15rem 0 !important;
  }

  /* ---- Scrollbars ---- */
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: #070C17; }
  ::-webkit-scrollbar-thumb {
    background: #1E293B;
    border-radius: 999px;
    border: 2px solid #070C17;
  }
  ::-webkit-scrollbar-thumb:hover { background: #334155; }

  /* ---- Sidebar Command Rail ---- */
  [data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0B1222 0%, #080E1B 100%) !important;
    border-right: 1px solid rgba(148, 163, 184, 0.12) !important;
  }
  [data-testid="stSidebar"] > div:first-child {
    padding-top: 1.2rem;
  }

  .soc-brand {
    display: flex;
    align-items: center;
    gap: 0.72rem;
    padding: 0.85rem 0.9rem;
    margin-bottom: 0.85rem;
    border-radius: var(--radius-md);
    background: linear-gradient(135deg, rgba(37, 99, 235, 0.22), rgba(15, 23, 42, 0.92));
    border: 1px solid rgba(56, 189, 248, 0.28);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
  }
  .soc-brand-icon {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: linear-gradient(135deg, #0EA5E9, #2563EB);
    box-shadow: 0 0 18px rgba(56, 189, 248, 0.35);
    flex-shrink: 0;
  }
  .soc-brand-title {
    font-size: 1.08rem;
    font-weight: 800;
    color: #F8FAFC;
    line-height: 1.15;
    letter-spacing: -0.02em;
  }
  .soc-brand-sub {
    font-size: 0.73rem;
    color: #93C5FD;
    margin-top: 2px;
  }

  .soc-side-status {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.52rem 0.75rem;
    border-radius: 10px;
    font-size: 0.80rem;
    font-weight: 600;
    margin-bottom: 0.65rem;
  }
  .soc-side-status.online {
    background: var(--ok-soft);
    border: 1px solid rgba(16, 185, 129, 0.32);
    color: var(--ok-text);
  }
  .soc-side-status.offline {
    background: var(--warn-soft);
    border: 1px solid rgba(245, 158, 11, 0.34);
    color: var(--warn-text);
  }
  .soc-dot {
    width: 8px;
    height: 8px;
    border-radius: 999px;
    display: inline-block;
    flex-shrink: 0;
  }
  .soc-dot.green {
    background: #10B981;
    box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.22), 0 0 10px #10B981;
  }
  .soc-dot.amber {
    background: #F59E0B;
    box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.22), 0 0 10px #F59E0B;
  }

  .soc-side-section {
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
    margin: 0.85rem 0 0.4rem 0;
  }

  .soc-side-kv {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 0.42rem 0.65rem;
    margin-bottom: 0.32rem;
    border-radius: 8px;
    background: rgba(15, 23, 42, 0.78);
    border: 1px solid var(--border-subtle);
    font-size: 0.78rem;
    gap: 0.5rem;
  }
  .soc-side-kv .k { color: var(--text-secondary); white-space: nowrap; }
  .soc-side-kv .v {
    color: #E2E8F0;
    font-family: var(--font-mono);
    font-weight: 600;
    font-size: 0.72rem;
    white-space: nowrap;
    direction: ltr;
  }

  /* ---- Hero Command Banner ---- */
  .soc-hero {
    position: relative;
    overflow: hidden;
    padding: 1.35rem 1.55rem 1.2rem 1.55rem;
    border-radius: var(--radius-lg);
    background:
      radial-gradient(600px 200px at 88% 10%, rgba(56, 189, 248, 0.16), transparent 65%),
      linear-gradient(135deg, #0C1830 0%, #0E1F42 52%, #111C38 100%);
    border: 1px solid rgba(56, 189, 248, 0.26);
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.06);
    margin-bottom: 1.15rem;
  }
  .soc-hero::before {
    content: "";
    position: absolute;
    inset: 0 0 auto 0;
    height: 2px;
    background: linear-gradient(90deg, transparent, #38BDF8, #6366F1, #10B981, transparent);
    opacity: 0.9;
  }
  .soc-hero-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 1rem;
  }
  .soc-hero-id {
    display: flex;
    align-items: center;
    gap: 0.95rem;
  }
  .soc-hero-emblem {
    width: 48px;
    height: 48px;
    border-radius: 13px;
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.20), rgba(37, 99, 235, 0.35));
    border: 1px solid rgba(56, 189, 248, 0.42);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    box-shadow: 0 0 24px rgba(56, 189, 248, 0.22);
  }
  .soc-hero-title {
    margin: 0;
    font-size: 1.48rem;
    font-weight: 800;
    color: #F8FAFC;
    line-height: 1.25;
  }
  .soc-hero-sub {
    margin: 0.22rem 0 0 0;
    font-size: 0.87rem;
    color: #94A3B8;
  }
  .soc-hero-live {
    display: inline-flex;
    align-items: center;
    gap: 0.48rem;
    padding: 0.42rem 0.85rem;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 700;
    font-family: var(--font-mono);
    letter-spacing: 0.04em;
    direction: ltr;
    white-space: nowrap;
  }
  .soc-hero-live.online {
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.38);
    color: #6EE7B7;
  }
  .soc-hero-live.offline {
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.38);
    color: #FCD34D;
  }
  .soc-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    margin-top: 0.92rem;
    padding-top: 0.82rem;
    border-top: 1px solid rgba(148, 163, 184, 0.12);
  }
  .soc-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.26rem 0.65rem;
    border-radius: 999px;
    background: rgba(8, 14, 28, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.18);
    font-size: 0.75rem;
    color: #CBD5E1;
    direction: ltr;
    font-family: var(--font-mono);
  }
  .soc-chip .lbl { color: #64748B; font-family: var(--font-ui); }
  .soc-chip.accent {
    border-color: rgba(56, 189, 248, 0.35);
    color: #7DD3FC;
  }
  .soc-chip.ok {
    border-color: rgba(16, 185, 129, 0.32);
    color: #6EE7B7;
  }
  .soc-chip.warn {
    border-color: rgba(245, 158, 11, 0.32);
    color: #FCD34D;
  }

  /* ---- Navigation Pills (Tabs) ---- */
  div[data-testid="stTabs"] [role="tablist"],
  div.stTabs [data-baseweb="tab-list"] {
    background: rgba(15, 23, 42, 0.88) !important;
    border: 1px solid var(--border-subtle) !important;
    border-radius: 13px !important;
    padding: 0.36rem !important;
    gap: 0.32rem !important;
    overflow-x: auto !important;
    scrollbar-width: thin;
  }
  div[data-testid="stTabs"] button[role="tab"],
  div.stTabs [data-baseweb="tab-list"] button[role="tab"] {
    border-radius: 9px !important;
    padding: 0.48rem 0.88rem !important;
    font-size: 0.83rem !important;
    font-weight: 600 !important;
    color: #94A3B8 !important;
    background: transparent !important;
    border: 1px solid transparent !important;
    white-space: nowrap !important;
    height: auto !important;
    transition: all 0.18s ease !important;
  }
  div[data-testid="stTabs"] button[role="tab"]:hover,
  div.stTabs [data-baseweb="tab-list"] button[role="tab"]:hover {
    color: #F1F5F9 !important;
    background: rgba(56, 189, 248, 0.09) !important;
    border-color: rgba(56, 189, 248, 0.22) !important;
  }
  div[data-testid="stTabs"] button[role="tab"][aria-selected="true"],
  div.stTabs [data-baseweb="tab-list"] button[role="tab"][aria-selected="true"] {
    color: #FFFFFF !important;
    background: linear-gradient(135deg, rgba(37, 99, 235, 0.65), rgba(14, 165, 233, 0.42)) !important;
    border: 1px solid rgba(56, 189, 248, 0.50) !important;
    box-shadow: 0 4px 14px rgba(14, 165, 233, 0.25) !important;
  }
  div[data-testid="stTabs"] [data-baseweb="tab-highlight"],
  div[data-testid="stTabs"] [data-baseweb="tab-border"],
  [data-baseweb="tab-highlight"], [data-baseweb="tab-border"] {
    display: none !important;
    height: 0 !important;
  }
  [data-baseweb="tab-panel"] {
    padding-top: 1.05rem !important;
  }

  /* ---- KPI Metric Cards ---- */
  [data-testid="stMetric"] {
    background: linear-gradient(180deg, rgba(20, 32, 56, 0.82), rgba(13, 21, 38, 0.92));
    border: 1px solid var(--border-subtle);
    border-top: 2px solid rgba(56, 189, 248, 0.52);
    border-radius: var(--radius-md);
    padding: 0.85rem 1rem !important;
    min-height: 122px !important;
    height: 100% !important;
    display: flex !important;
    flex-direction: column !important;
    justify-content: space-between !important;
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.24);
    transition: transform 0.15s ease, border-color 0.15s ease;
  }
  [data-testid="stMetric"]:hover {
    transform: translateY(-1px);
    border-color: rgba(56, 189, 248, 0.42);
  }
  [data-testid="stMetricLabel"] {
    font-size: 0.78rem !important;
    color: var(--text-secondary) !important;
    font-weight: 600 !important;
  }
  [data-testid="stMetricValue"] {
    font-size: 1.55rem !important;
    font-weight: 800 !important;
    color: #F8FAFC !important;
    font-variant-numeric: tabular-nums;
    font-family: var(--font-mono) !important;
    direction: ltr;
    text-align: start;
  }
  [data-testid="stMetricDelta"] {
    font-size: 0.76rem !important;
    font-weight: 600 !important;
    direction: ltr;
  }

  /* ---- Buttons ---- */
  .stButton > button, .stDownloadButton > button {
    border-radius: 10px !important;
    font-weight: 600 !important;
    font-size: 0.86rem !important;
    padding: 0.50rem 1.05rem !important;
    transition: all 0.16s ease !important;
    border: 1px solid rgba(148, 163, 184, 0.22) !important;
    background: rgba(20, 32, 56, 0.82) !important;
    color: #E2E8F0 !important;
  }
  .stButton > button:hover, .stDownloadButton > button:hover {
    border-color: rgba(56, 189, 248, 0.58) !important;
    background: rgba(30, 48, 82, 0.92) !important;
    color: #FFFFFF !important;
    transform: translateY(-1px);
    box-shadow: 0 6px 18px rgba(14, 165, 233, 0.16);
  }
  .stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #2563EB 0%, #0EA5E9 100%) !important;
    border: 1px solid rgba(125, 211, 252, 0.45) !important;
    color: #FFFFFF !important;
    box-shadow: 0 8px 20px rgba(37, 99, 235, 0.30) !important;
  }
  .stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #1D4ED8 0%, #0284C7 100%) !important;
    box-shadow: 0 10px 26px rgba(14, 165, 233, 0.38) !important;
  }

  /* ---- Inputs, Selects, Uploaders, Expanders ---- */
  [data-baseweb="select"] > div,
  [data-baseweb="input"] > div,
  textarea {
    background: rgba(11, 18, 34, 0.92) !important;
    border-color: rgba(148, 163, 184, 0.20) !important;
    border-radius: 10px !important;
    color: #F1F5F9 !important;
  }
  [data-baseweb="select"] > div:focus-within,
  textarea:focus {
    border-color: rgba(56, 189, 248, 0.65) !important;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.16) !important;
  }

  [data-testid="stFileUploader"] section {
    background: rgba(15, 23, 42, 0.72) !important;
    border: 1px dashed rgba(56, 189, 248, 0.35) !important;
    border-radius: var(--radius-md) !important;
  }

  [data-testid="stExpander"] {
    background: rgba(15, 23, 42, 0.68) !important;
    border: 1px solid var(--border-subtle) !important;
    border-radius: var(--radius-md) !important;
    overflow: hidden;
  }
  [data-testid="stExpander"] summary {
    font-weight: 600 !important;
    color: #E2E8F0 !important;
  }
  [data-testid="stExpander"] summary:hover {
    color: #7DD3FC !important;
  }

  [data-testid="stDataFrame"] {
    border: 1px solid var(--border-subtle) !important;
    border-radius: var(--radius-md) !important;
    overflow: hidden;
  }

  [data-testid="stCodeBlock"] pre {
    background: var(--bg-inset) !important;
    border: 1px solid rgba(148, 163, 184, 0.14) !important;
    border-radius: var(--radius-sm) !important;
    font-family: var(--font-mono) !important;
    font-size: 0.82rem !important;
    direction: ltr;
    text-align: left;
  }

  /* ---- Chat Messages ---- */
  [data-testid="stChatMessage"] {
    background: rgba(15, 23, 42, 0.76) !important;
    border: 1px solid var(--border-subtle) !important;
    border-radius: var(--radius-md) !important;
    padding: 0.9rem 1.05rem !important;
    margin-bottom: 0.65rem !important;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.18);
  }
  [data-testid="stChatMessageContent"] p,
  [data-testid="stChatMessageContent"] li {
    unicode-bidi: plaintext;
    text-align: start;
    line-height: 1.65;
  }
  [data-testid="stChatInput"] {
    background: rgba(11, 18, 34, 0.94) !important;
    border: 1px solid rgba(56, 189, 248, 0.30) !important;
    border-radius: 14px !important;
  }

  /* ---- Custom Triage Detail Card ---- */
  .stage-card {
    background: linear-gradient(180deg, #101B33 0%, #0B1325 100%);
    border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: var(--radius-lg);
    padding: 1.1rem 1.25rem;
    color: #E2E8F0;
    margin: 0.65rem 0 0.85rem 0;
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.32);
  }
  .stage-card.tp { border-right: 4px solid var(--crit); }
  .stage-card.fp { border-right: 4px solid var(--ok); }
  .stage-card.inv { border-right: 4px solid var(--warn); }

  .stage-card-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
    padding-bottom: 0.72rem;
    margin-bottom: 0.72rem;
    border-bottom: 1px solid rgba(148, 163, 184, 0.12);
  }
  .stage-card-rule {
    font-size: 0.92rem;
    font-weight: 700;
    color: #F8FAFC;
    margin-bottom: 0.38rem;
  }
  .stage-card-exp {
    font-size: 0.91rem;
    color: #CBD5E1;
    line-height: 1.65;
    margin-bottom: 0.72rem;
  }
  .stage-card-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    padding-top: 0.62rem;
    border-top: 1px solid rgba(148, 163, 184, 0.10);
    font-size: 0.76rem;
    color: #94A3B8;
  }

  /* ---- Badges ---- */
  .soc-badge {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.22rem 0.68rem;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    white-space: nowrap;
  }
  .badge-tp {
    background: var(--crit-soft);
    border: 1px solid rgba(239, 68, 68, 0.45);
    color: var(--crit-text);
  }
  .badge-fp {
    background: var(--ok-soft);
    border: 1px solid rgba(16, 185, 129, 0.45);
    color: var(--ok-text);
  }
  .badge-inv {
    background: var(--warn-soft);
    border: 1px solid rgba(245, 158, 11, 0.45);
    color: var(--warn-text);
  }
  .badge-guard {
    background: var(--guard-soft);
    border: 1px solid rgba(168, 85, 247, 0.48);
    color: var(--guard-text);
    font-family: var(--font-mono);
    direction: ltr;
  }
  .badge-tech {
    background: rgba(56, 189, 248, 0.13);
    border: 1px solid rgba(56, 189, 248, 0.38);
    color: #7DD3FC;
    font-family: var(--font-mono);
    direction: ltr;
  }
  .badge-sev {
    background: rgba(148, 163, 184, 0.12);
    border: 1px solid rgba(148, 163, 184, 0.28);
    color: #E2E8F0;
    font-family: var(--font-mono);
    direction: ltr;
  }

  /* ---- Section Header Banner ---- */
  .soc-section-hdr {
    margin: 0.15rem 0 0.85rem 0;
    padding-bottom: 0.55rem;
    border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  }
  .soc-section-hdr h3 {
    margin: 0 !important;
    font-size: 1.22rem !important;
    color: #F8FAFC !important;
  }
  .soc-section-hdr p {
    margin: 0.24rem 0 0 0 !important;
    font-size: 0.85rem !important;
    color: #94A3B8 !important;
  }

  /* ---- Chat Welcome Card ---- */
  .soc-welcome {
    padding: 1.35rem 1.45rem;
    border-radius: var(--radius-lg);
    background: linear-gradient(135deg, rgba(15, 23, 42, 0.90), rgba(19, 34, 62, 0.72));
    border: 1px solid rgba(56, 189, 248, 0.22);
    margin: 0.75rem 0 1.05rem 0;
  }
  .soc-welcome h4 {
    margin: 0 0 0.35rem 0 !important;
    padding: 0 !important;
    font-size: 1.02rem !important;
    color: #E0F2FE !important;
  }
  .soc-welcome p {
    margin: 0 !important;
    font-size: 0.86rem !important;
    color: #94A3B8 !important;
    line-height: 1.65;
  }
  .soc-welcome-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 0.65rem;
    margin-top: 0.9rem;
  }
  .soc-welcome-item {
    padding: 0.65rem 0.82rem;
    border-radius: 10px;
    background: rgba(8, 14, 28, 0.66);
    border: 1px solid rgba(148, 163, 184, 0.14);
    font-size: 0.81rem;
    color: #CBD5E1;
  }
  .soc-welcome-item strong {
    display: block;
    color: #7DD3FC;
    margin-bottom: 0.18rem;
    font-size: 0.82rem;
  }

  /* ---- Readiness Grid (symmetric 4x2 on desktop, 2 cols on smaller screens) ---- */
  .soc-ready-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.82rem;
    margin: 0.65rem 0 1.05rem 0;
  }
  @media (max-width: 980px) {
    .soc-ready-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  .soc-ready-card {
    padding: 0.9rem 1.05rem;
    border-radius: var(--radius-md);
    background: linear-gradient(180deg, #101B33 0%, #0B1325 100%);
    border: 1px solid var(--border-subtle);
    box-shadow: 0 6px 18px rgba(0, 0, 0, 0.22);
  }
  .soc-ready-card.ok { border-top: 2px solid var(--ok); }
  .soc-ready-card.warn { border-top: 2px solid var(--warn); }
  .soc-ready-card.info { border-top: 2px solid var(--accent-cyan); }
  .soc-ready-lbl {
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .soc-ready-val {
    font-size: 1.08rem;
    font-weight: 700;
    color: #F8FAFC;
    margin-top: 0.28rem;
    font-family: var(--font-mono);
    direction: ltr;
    word-break: break-word;
  }
  .soc-ready-sub {
    font-size: 0.76rem;
    color: var(--text-secondary);
    margin-top: 0.26rem;
    direction: ltr;
    word-break: break-word;
  }

  /* ---- Dialectical Cards ---- */
  .soc-dial-card {
    padding: 1.0rem 1.15rem;
    border-radius: var(--radius-md);
    background: linear-gradient(180deg, #101B33 0%, #0B1325 100%);
    border: 1px solid var(--border-subtle);
    margin-bottom: 0.65rem;
    height: 100%;
  }
  .soc-dial-card.pros { border-top: 3px solid var(--crit); }
  .soc-dial-card.skep { border-top: 3px solid var(--ok); }
  .soc-dial-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.55rem;
    gap: 0.5rem;
  }
  .soc-dial-title { font-size: 0.94rem; font-weight: 700; color: #F8FAFC; }
  .soc-dial-body { font-size: 0.87rem; color: #CBD5E1; line-height: 1.6; }
  .soc-dial-card ul {
    margin: 0.55rem 0 0 0;
    padding-inline-start: 1.15rem;
    color: #94A3B8;
    font-size: 0.82rem;
    line-height: 1.55;
  }

  /* ---- Injection Comparison Banners ---- */
  .soc-cmp-hdr {
    padding: 0.65rem 0.95rem;
    border-radius: var(--radius-sm);
    font-size: 0.92rem;
    font-weight: 700;
    margin-bottom: 0.55rem;
  }
  .soc-cmp-hdr.vuln {
    background: var(--crit-soft);
    border: 1px solid rgba(239, 68, 68, 0.36);
    color: var(--crit-text);
  }
  .soc-cmp-hdr.hard {
    background: var(--ok-soft);
    border: 1px solid rgba(16, 185, 129, 0.36);
    color: var(--ok-text);
  }
</style>
"""

SHIELD_SVG_SM = (
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg">'
    '<path d="M12 2L4 5.6V11.8C4 16.9 7.4 21.4 12 22.8C16.6 21.4 20 16.9 20 11.8V5.6L12 2Z" '
    'fill="rgba(255,255,255,0.18)" stroke="#FFFFFF" stroke-width="1.8" stroke-linejoin="round"/>'
    '<path d="M9 12.2L11.2 14.4L15.4 9.8" stroke="#FFFFFF" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

SHIELD_SVG_LG = (
    '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg">'
    '<path d="M12 2L4 5.6V11.8C4 16.9 7.4 21.4 12 22.8C16.6 21.4 20 16.9 20 11.8V5.6L12 2Z" '
    'fill="rgba(56,189,248,0.22)" stroke="#7DD3FC" stroke-width="1.8" stroke-linejoin="round"/>'
    '<path d="M9 12.2L11.2 14.4L15.4 9.8" stroke="#E0F2FE" stroke-width="2.1" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def render_section_header(title: str, subtitle: str = "", *, rtl: bool = True) -> str:
    dir_attr = "rtl" if rtl else "ltr"
    sub_html = f"<p>{html.escape(subtitle)}</p>" if subtitle else ""
    return (
        f'<div class="soc-section-hdr" dir="{dir_attr}">'
        f"<h3>{html.escape(title)}</h3>"
        f"{sub_html}"
        "</div>"
    )


def render_hero_banner(
    *,
    title: str,
    subtitle: str,
    selected_model: str,
    cpu_only: bool,
    guard_enabled: bool,
    ollama_online: bool,
    sigma_count: int,
    mitre_count: int,
    rtl: bool = True,
) -> str:
    dir_attr = "rtl" if rtl else "ltr"
    state_cls = "online" if ollama_online else "offline"
    dot_cls = "green" if ollama_online else "amber"
    state_txt = "OLLAMA LIVE · OFFLINE" if ollama_online else "HEURISTIC FALLBACK"
    mode_txt = "CPU-Only (num_gpu=0)" if cpu_only else "Auto Compute"
    guard_cls = "ok" if guard_enabled else "warn"
    guard_txt = "ON" if guard_enabled else "OFF"
    return (
        f'<div class="soc-hero" dir="{dir_attr}">'
        '  <div class="soc-hero-row">'
        '    <div class="soc-hero-id">'
        f'      <div class="soc-hero-emblem">{SHIELD_SVG_LG}</div>'
        "      <div>"
        f'        <h2 class="soc-hero-title">{html.escape(title)}</h2>'
        f'        <p class="soc-hero-sub">{html.escape(subtitle)}</p>'
        "      </div>"
        "    </div>"
        f'    <div class="soc-hero-live {state_cls}">'
        f'      <span class="soc-dot {dot_cls}"></span>'
        f"      <span>{state_txt}</span>"
        "    </div>"
        "  </div>"
        '  <div class="soc-chips">'
        f'    <span class="soc-chip accent"><span class="lbl">Model</span> {html.escape(selected_model)}</span>'
        f'    <span class="soc-chip"><span class="lbl">Mode</span> {html.escape(mode_txt)}</span>'
        f'    <span class="soc-chip {guard_cls}"><span class="lbl">Injection Guard</span> {guard_txt}</span>'
        f'    <span class="soc-chip"><span class="lbl">Sigma</span> {sigma_count} rules</span>'
        f'    <span class="soc-chip"><span class="lbl">MITRE ATT&amp;CK</span> {mitre_count}</span>'
        '    <span class="soc-chip ok"><span class="lbl">Privacy</span> 100% Air-Gapped</span>'
        "  </div>"
        "</div>"
    )


def render_sidebar_brand(*, ollama_online: bool, model_count: int) -> str:
    st_cls = "online" if ollama_online else "offline"
    dot_cls = "green" if ollama_online else "amber"
    st_txt = (
        f"Ollama متصل ({model_count} نماذج محلية)"
        if ollama_online
        else "Ollama غير مشغّل (وضع احتياطي)"
    )
    return (
        '<div class="soc-brand" dir="ltr">'
        f'  <div class="soc-brand-icon">{SHIELD_SVG_SM}</div>'
        "  <div>"
        '    <div class="soc-brand-title">LocalSOC</div>'
        '    <div class="soc-brand-sub">Offline Command Console</div>'
        "  </div>"
        "</div>"
        f'<div class="soc-side-status {st_cls}" dir="rtl">'
        f'  <span class="soc-dot {dot_cls}"></span>'
        f"  <span>{html.escape(st_txt)}</span>"
        "</div>"
    )


def render_ready_card(label: str, value: str, sub: str = "", *, tone: str = "info") -> str:
    sub_html = f'<div class="soc-ready-sub">{html.escape(sub)}</div>' if sub else ""
    return (
        f'<div class="soc-ready-card {tone}" dir="ltr">'
        f'  <div class="soc-ready-lbl">{html.escape(label)}</div>'
        f'  <div class="soc-ready-val">{html.escape(value)}</div>'
        f"  {sub_html}"
        "</div>"
    )
