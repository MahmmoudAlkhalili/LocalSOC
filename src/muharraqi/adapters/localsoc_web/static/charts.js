/* ==========================================================================
   LocalSOC Charts — Pure Handcrafted Offline SVG Visualization Engine
   Zero external libraries · Crisp retina rendering · Dark Obsidian Palette
   ========================================================================== */
(function () {
  "use strict";

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderSparkline(values, color) {
    const c = color || "#38BDF8";
    const arr = Array.isArray(values) && values.length >= 2 ? values : [1, 2, 1.8, 3, 2.5, 4];
    const w = 96, h = 28, pad = 3;
    const min = Math.min(...arr);
    const max = Math.max(...arr);
    const range = max - min || 1;
    const pts = arr.map((v, i) => {
      const x = pad + (i / (arr.length - 1)) * (w - pad * 2);
      const y = h - pad - ((v - min) / range) * (h - pad * 2);
      return [x, y];
    });
    const dLine = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    const dArea = `${dLine} L${pts[pts.length - 1][0].toFixed(1)},${h} L${pts[0][0].toFixed(1)},${h} Z`;
    const last = pts[pts.length - 1];
    const gid = "sg_" + c.replace(/[^a-z0-9]/gi, "") + "_" + Math.floor(Math.random() * 1e6);
    return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true">
      <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${c}" stop-opacity="0.32"/>
        <stop offset="100%" stop-color="${c}" stop-opacity="0"/>
      </linearGradient></defs>
      <path d="${dArea}" fill="url(#${gid})"/>
      <path d="${dLine}" fill="none" stroke="${c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="2.4" fill="${c}"/>
    </svg>`;
  }

  function renderGaugeRing(pct, color, label, size) {
    const s = size || 84;
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const r = (s - 10) / 2;
    const circ = 2 * Math.PI * r;
    const dash = (clamped / 100) * circ;
    return `<svg viewBox="0 0 ${s} ${s}" width="${s}" height="${s}" style="flex-shrink:0">
      <circle cx="${s / 2}" cy="${s / 2}" r="${r}" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="7"/>
      <circle cx="${s / 2}" cy="${s / 2}" r="${r}" fill="none" stroke="${color}" stroke-width="7"
        stroke-linecap="round" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
        transform="rotate(-90 ${s / 2} ${s / 2})"/>
      <text x="${s / 2}" y="${s / 2 - 1}" text-anchor="middle" dominant-baseline="middle"
        fill="#F1F5F9" font-family="Cascadia Code,Consolas,monospace" font-size="${Math.round(s * 0.21)}" font-weight="700">${clamped.toFixed(0)}%</text>
      ${label ? `<text x="${s / 2}" y="${s / 2 + s * 0.19}" text-anchor="middle" fill="#64748B" font-size="9">${esc(label)}</text>` : ""}
    </svg>`;
  }

  function renderDonutChart(segments, centerValue, centerLabel) {
    const total = segments.reduce((s, x) => s + (Number(x.value) || 0), 0);
    const size = 186, r = 68, cx = size / 2, cy = size / 2, sw = 20;
    const circ = 2 * Math.PI * r;
    let offset = 0;
    const arcs = total > 0
      ? segments.filter(s => s.value > 0).map((seg) => {
          const frac = seg.value / total;
          const len = Math.max(0, frac * circ - 2.5);
          const el = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${seg.color}" stroke-width="${sw}"
            stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"
            transform="rotate(-90 ${cx} ${cy})"><title>${esc(seg.label)}: ${seg.value}</title></circle>`;
          offset += frac * circ;
          return el;
        }).join("")
      : `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="${sw}"/>`;

    const legend = segments.map((s) => {
      const pct = total > 0 ? ((s.value / total) * 100).toFixed(0) : "0";
      return `<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;font-size:12.5px;">
        <span style="display:inline-flex;align-items:center;gap:8px;color:#CBD5E1">
          <span style="width:9px;height:9px;border-radius:3px;background:${s.color};display:inline-block"></span>
          ${esc(s.label)}
        </span>
        <span class="mono" style="color:#94A3B8"><strong style="color:#F1F5F9">${s.value}</strong> · ${pct}%</span>
      </div>`;
    }).join("");

    return `<div style="display:flex;align-items:center;gap:22px;flex-wrap:wrap;justify-content:center;width:100%">
      <svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" style="width:176px;height:176px;flex-shrink:0">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(148,163,184,0.08)" stroke-width="${sw}"/>
        ${arcs}
        <text x="${cx}" y="${cy - 4}" text-anchor="middle" dominant-baseline="middle"
          fill="#F1F5F9" font-family="Cascadia Code,Consolas,monospace" font-size="26" font-weight="700">${esc(centerValue)}</text>
        <text x="${cx}" y="${cy + 18}" text-anchor="middle" fill="#64748B" font-size="11">${esc(centerLabel)}</text>
      </svg>
      <div style="display:flex;flex-direction:column;gap:9px;min-width:155px;flex:1">${legend}</div>
    </div>`;
  }

  function renderPipelineFunnel(stages) {
    // stages: [{label, sub, count, color}]
    const maxVal = Math.max(...stages.map(s => Number(s.count) || 0), 1);
    return `<div style="display:flex;flex-direction:column;gap:11px;width:100%">
      ${stages.map((st, idx) => {
        const val = Number(st.count) || 0;
        const pct = Math.max(val > 0 ? 10 : 4, Math.round((val / maxVal) * 100));
        const conv = idx > 0 && stages[idx - 1].count > 0
          ? `${Math.round((val / stages[idx - 1].count) * 100)}%`
          : "100%";
        return `<div>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:4px;font-size:12.5px">
            <div style="display:flex;align-items:center;gap:8px;min-width:0">
              <span class="mono" style="font-size:10.5px;color:${st.color};background:rgba(15,23,42,0.9);border:1px solid ${st.color}44;border-radius:5px;padding:1px 6px">S${idx + 1}</span>
              <span style="font-weight:600;color:#E2E8F0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(st.label)}</span>
              <span style="color:#64748B;font-size:11.5px;display:none" class="stage-sub-inline">${esc(st.sub)}</span>
            </div>
            <div class="mono" style="font-size:12px;white-space:nowrap">
              <strong style="color:#F1F5F9">${val}</strong>
              <span style="color:#64748B;font-size:10.5px;margin-inline-start:6px">${idx === 0 ? "raw" : conv}</span>
            </div>
          </div>
          <div style="height:10px;background:rgba(148,163,184,0.09);border-radius:99px;overflow:hidden;direction:ltr">
            <div style="width:${pct}%;height:100%;border-radius:99px;background:linear-gradient(90deg,${st.color}aa,${st.color});transition:width 0.45s ease"></div>
          </div>
        </div>`;
      }).join("")}
    </div>`;
  }

  function renderCommitteeBars(arms, mode) {
    // mode: "bq" (BQ Reduction with 95% CI whiskers) | "f1" (F1 + Hit@5 + Top-1)
    if (!arms || !arms.length) return `<div class="empty-state">No benchmark data</div>`;
    const W = 680, H = 282, padL = 52, padR = 24, padT = 38, padB = 56;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const shortName = (n) => String(n || "")
      .replace("A0_sigma_only", "A0 Sigma")
      .replace("A1_severity_based", "A1 Sev")
      .replace("A2_logistic_regression", "A2 LogReg")
      .replace("B_bm25_top5", "B BM25")
      .replace("C_local_slm", "C SLM")
      .replace("D_slm_verified_refer", "D Verified")
      .replace("E_cascade_optional", "E Cascade");

    const gridTicks = [0, 0.25, 0.5, 0.75, 1.0];
    const grid = gridTicks.map((t) => {
      const y = padT + plotH - t * plotH;
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(148,163,184,0.1)" stroke-dasharray="${t === 0 ? "" : "3 3"}"/>
        <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#64748B" font-family="Cascadia Code,Consolas,monospace" font-size="10.5">${Math.round(t * 100)}%</text>`;
    }).join("");

    const step = plotW / arms.length;
    let body = "";
    let legend = "";

    if (mode === "bq") {
      // Target >= 20% threshold reference line
      const y20 = padT + plotH - 0.20 * plotH;
      body += `<line x1="${padL}" y1="${y20}" x2="${W - padR}" y2="${y20}" stroke="#10B981" stroke-width="1.3" stroke-dasharray="5 4"/>
        <text x="${W - padR - 4}" y="${y20 - 6}" text-anchor="end" fill="#34D399" font-family="Cascadia Code,Consolas,monospace" font-size="10">Target ≥ 20%</text>`;
      body += arms.map((a, i) => {
        const bq = a.targets?.bq_reduction_bootstrap || { point_estimate: a.benign_reduction_vs_a0 || 0, ci_low: 0, ci_high: 0 };
        const val = Math.max(0, Math.min(1, Number(bq.point_estimate) || 0));
        const lo = Math.max(0, Math.min(1, Number(bq.ci_low) || 0));
        const hi = Math.max(0, Math.min(1, Number(bq.ci_high) || 0));
        const cx = padL + i * step + step / 2;
        const bw = Math.min(44, step * 0.56);
        const bh = Math.max(val > 0 ? 2 : 0, val * plotH);
        const yBar = padT + plotH - bh;
        const yLo = padT + plotH - lo * plotH;
        const yHi = padT + plotH - hi * plotH;
        const col = a.targets?.target1_status === "met" ? "#10B981" : (val >= 0.2 ? "#38BDF8" : "#64748B");
        return `<g>
          <rect x="${cx - bw / 2}" y="${yBar}" width="${bw}" height="${bh}" rx="6" fill="${col}" fill-opacity="0.82">
            <title>${esc(a.arm_name)}: ${(val * 100).toFixed(1)}% [95% CI: ${(lo * 100).toFixed(1)}% – ${(hi * 100).toFixed(1)}%]</title>
          </rect>
          ${hi > lo ? `<line x1="${cx}" y1="${yHi}" x2="${cx}" y2="${yLo}" stroke="#E2E8F0" stroke-width="1.6"/>
          <line x1="${cx - 6}" y1="${yHi}" x2="${cx + 6}" y2="${yHi}" stroke="#E2E8F0" stroke-width="1.6"/>
          <line x1="${cx - 6}" y1="${yLo}" x2="${cx + 6}" y2="${yLo}" stroke="#E2E8F0" stroke-width="1.6"/>` : ""}
          <rect x="${cx - 22}" y="${Math.max(4, Math.min(yBar, yHi) - 24)}" width="44" height="17" rx="4" fill="#0D1321" fill-opacity="0.92"/>
          <text x="${cx}" y="${Math.max(16, Math.min(yBar, yHi) - 12)}" text-anchor="middle" fill="#F1F5F9" font-family="Cascadia Code,Consolas,monospace" font-size="10.5" font-weight="600">${(val * 100).toFixed(1)}%</text>
          <text x="${cx}" y="${H - 28}" text-anchor="middle" fill="#CBD5E1" font-family="Cascadia Code,Consolas,monospace" font-size="10.5">${esc(shortName(a.arm_name))}</text>
          <text x="${cx}" y="${H - 13}" text-anchor="middle" fill="#64748B" font-family="Cascadia Code,Consolas,monospace" font-size="9.5">ΔFN=${a.extra_missed_vs_a0 ?? 0}</text>
        </g>`;
      }).join("");
      legend = `<div style="display:flex;gap:14px;justify-content:center;font-size:11.5px;color:#94A3B8;margin-top:4px">
        <span><span style="display:inline-block;width:9px;height:9px;background:#38BDF8;border-radius:2px;margin-inline-end:5px"></span>BQ Reduction %</span>
        <span><span style="display:inline-block;width:10px;height:2px;background:#E2E8F0;vertical-align:middle;margin-inline-end:5px"></span>95% Paired Cluster Bootstrap CI</span>
        <span><span style="display:inline-block;width:12px;border-top:2px dashed #10B981;vertical-align:middle;margin-inline-end:5px"></span><bdi dir="ltr">≥20% Goal</bdi></span>
      </div>`;
    } else {
      body += arms.map((a, i) => {
        const cx = padL + i * step + step / 2;
        const bw = Math.min(14, step * 0.22);
        const series = [
          { v: Number(a.f1) || 0, c: "#38BDF8", n: "F1" },
          { v: Number(a.hit_at_5) || 0, c: "#A78BFA", n: "Hit@5" },
          { v: Number(a.top1_accuracy) || 0, c: "#10B981", n: "Top-1" },
        ];
        const bars = series.map((s, si) => {
          const x = cx + (si - 1) * (bw + 3) - bw / 2;
          const bh = Math.max(s.v > 0 ? 2 : 0, Math.min(1, s.v) * plotH);
          const y = padT + plotH - bh;
          return `<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="3.5" fill="${s.c}" fill-opacity="0.88">
            <title>${esc(a.arm_name)} · ${s.n}: ${(s.v * 100).toFixed(1)}%</title>
          </rect>`;
        }).join("");
        return `<g>${bars}
          <text x="${cx}" y="${H - 28}" text-anchor="middle" fill="#CBD5E1" font-family="Cascadia Code,Consolas,monospace" font-size="10.5">${esc(shortName(a.arm_name))}</text>
          <text x="${cx}" y="${H - 13}" text-anchor="middle" fill="#64748B" font-family="Cascadia Code,Consolas,monospace" font-size="9.5">F1 ${(Number(a.f1 || 0) * 100).toFixed(0)}%</text>
        </g>`;
      }).join("");
      legend = `<div style="display:flex;gap:14px;justify-content:center;font-size:11.5px;color:#94A3B8;margin-top:4px">
        <span><span style="display:inline-block;width:9px;height:9px;background:#38BDF8;border-radius:2px;margin-inline-end:5px"></span>F1 Score</span>
        <span><span style="display:inline-block;width:9px;height:9px;background:#A78BFA;border-radius:2px;margin-inline-end:5px"></span>MITRE Hit@5</span>
        <span><span style="display:inline-block;width:9px;height:9px;background:#10B981;border-radius:2px;margin-inline-end:5px"></span>Top-1 Accuracy</span>
      </div>`;
    }

    return `<div style="width:100%;direction:ltr" dir="ltr">
      <svg viewBox="0 0 ${W} ${H}" direction="ltr" style="width:100%;height:auto;display:block;direction:ltr">${grid}${body}</svg>
      ${legend}
    </div>`;
  }

  function renderAtomicChart(rows) {
    if (!rows || !rows.length) return `<div class="empty-state">No Atomic Red Team comparison rows</div>`;
    const W = 540, H = 220, padL = 48, padR = 20, padT = 20, padB = 42;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const step = plotW / rows.length;
    const grid = [0, 0.5, 1].map((t) => {
      const y = padT + plotH - t * plotH;
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(148,163,184,0.1)"/>
        <text x="${padL - 7}" y="${y + 4}" text-anchor="end" fill="#64748B" font-family="Cascadia Code,Consolas,monospace" font-size="10">${Math.round(t * 100)}%</text>`;
    }).join("");
    const bars = rows.map((r, i) => {
      const cx = padL + i * step + step / 2;
      const bw = Math.min(20, step * 0.34);
      const o = Math.max(0, Math.min(1, Number(r.original_recall) || 0));
      const m = Math.max(0, Math.min(1, Number(r.modified_recall) || 0));
      const lbl = String(r.arm_name || "").split("_")[0];
      return `<g>
        <rect x="${cx - bw - 2}" y="${padT + plotH - o * plotH}" width="${bw}" height="${Math.max(2, o * plotH)}" rx="4" fill="#A78BFA" fill-opacity="0.88"><title>Original: ${(o * 100).toFixed(1)}%</title></rect>
        <rect x="${cx + 2}" y="${padT + plotH - m * plotH}" width="${bw}" height="${Math.max(2, m * plotH)}" rx="4" fill="#38BDF8" fill-opacity="0.88"><title>Modified: ${(m * 100).toFixed(1)}%</title></rect>
        <text x="${cx}" y="${H - 18}" text-anchor="middle" fill="#CBD5E1" font-family="Cascadia Code,Consolas,monospace" font-size="10.5">${esc(lbl)}</text>
      </g>`;
    }).join("");
    return `<div style="width:100%;direction:ltr">
      <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto;display:block">${grid}${bars}</svg>
      <div style="display:flex;gap:14px;justify-content:center;font-size:11.5px;color:#94A3B8">
        <span><span style="display:inline-block;width:9px;height:9px;background:#A78BFA;border-radius:2px;margin-inline-end:5px"></span>Original Recall (20)</span>
        <span><span style="display:inline-block;width:9px;height:9px;background:#38BDF8;border-radius:2px;margin-inline-end:5px"></span>Modified Recall (20)</span>
      </div>
    </div>`;
  }

  function renderLatencyBars(items) {
    // items: [{label, ms, color}]
    if (!items || !items.length) return `<div class="empty-state">—</div>`;
    const maxMs = Math.max(...items.map(x => Number(x.ms) || 0), 1);
    return `<div style="display:flex;flex-direction:column;gap:8px;width:100%;direction:ltr">
      ${items.slice(0, 10).map((it) => {
        const w = Math.max(4, Math.round(((Number(it.ms) || 0) / maxMs) * 100));
        return `<div style="display:grid;grid-template-columns:108px minmax(0,1fr) 68px;align-items:center;gap:10px;font-size:11.5px">
          <span class="mono" style="color:#CBD5E1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(it.label)}</span>
          <div style="height:8px;border-radius:99px;background:rgba(148,163,184,0.1);overflow:hidden">
            <div style="width:${w}%;height:100%;border-radius:99px;background:${it.color || "#38BDF8"}"></div>
          </div>
          <span class="mono" style="color:#94A3B8;text-align:right">${Number(it.ms || 0).toFixed(it.unit === "s" ? 1 : 0)} ${it.unit || "ms"}</span>
        </div>`;
      }).join("")}
    </div>`;
  }

  window.LocalCharts = {
    renderSparkline,
    renderGaugeRing,
    renderDonutChart,
    renderPipelineFunnel,
    renderCommitteeBars,
    renderAtomicChart,
    renderLatencyBars,
  };
})();
