// Result card rendering + Multimodal SOC Views (backed by FastAPI + SQLite + ML models)
const C = { c: ["red", "#DC2626"], w: ["amber", "#D97706"], s: ["emerald", "#059669"] };

const pg = (t, sub, b) =>
  `<div class="px-10 py-8 max-w-6xl"><h1 class="font-headline-lg text-3xl font-bold text-slate-900">${t}</h1><p class="text-sm text-slate-600 mb-6">${sub}</p>${b}</div>`;
const bx = (t, b) =>
  `<div class="bg-white border border-[#E6E0D6] rounded-xl p-5 shadow-sm mb-4"><div class="font-label-sm text-[11px] uppercase tracking-wider text-slate-500 font-bold mb-3">${t}</div>${b}</div>`;
const btn = (id, t, c = "bg-blue-600 hover:bg-blue-700 text-white") =>
  `<button id="${id}" type="button" class="${c} text-xs font-bold px-4 py-2 rounded">${t}</button>`;
const ta = (id, ph, v = "") =>
  `<textarea id="${id}" rows="6" placeholder="${ph}" class="w-full border border-[#E6E0D6] rounded p-3 font-code-sm text-xs bg-[#FAF8F5]">${v}</textarea>`;
const bdg = (s, k) => {
  const c = (C[k] || C.w)[1];
  return `<span class="font-code-sm text-[11px] px-2 py-0.5 rounded font-bold border" style="color:${c};border-color:${c}55;background:${c}14">${esc(s)}</span>`;
};
const tbl = (h, rows) =>
  `<div class="overflow-x-auto"><table class="w-full text-sm"><thead><tr class="bg-[#F5F2EB] text-left text-[11px] uppercase text-slate-500">${h
    .map((x) => `<th class="px-3 py-2">${x}</th>`)
    .join("")}</tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr class="border-t border-[#E6E0D6] hover:bg-[#FAF8F5]">${r
          .map((x) => `<td class="px-3 py-2">${x}</td>`)
          .join("")}</tr>`
    )
    .join("")}</tbody></table></div>`;
const rowH = (r) => [
  `<span class="font-code-sm text-xs font-semibold">${esc(r.id)}</span>`,
  `<span class="font-code-sm text-xs break-all">${esc(r.host)}</span>`,
  `<span class="font-code-sm font-bold">${r.score}</span>`,
  bdg(r.v[0], r.v[2]),
  `<span class="font-code-sm text-xs text-slate-500">${esc(r.t)}</span>`,
];

function card(item) {
  const report = item.report;
  const c = (C[item.v[2]] || C.w)[1];

  if (!report) {
    return `<div class="bg-white border border-[#E6E0D6] rounded-xl p-5 shadow-sm">
      <div class="text-sm font-bold">${esc(item.id)} — ${esc(item.url)} (${item.score}/100)</div>
    </div>`;
  }

  const tf = report.threat_fusion || {};
  const cb = tf.confidence_boundary || {};
  const radar = tf.radar_metrics || {};
  const nlp = report.nlp_intent || {};
  const dom = report.domain_analysis || {};
  const web = report.web_sandbox || {};
  const vis = report.vision_analysis || {};
  const story = report.attack_story || {};
  const email = report.email_forensics || {};
  const targetDom = dom.primary_target_domain || {};

  const signalsHtml = (tf.signals || [])
    .map((s) => {
      const borderCol =
        s.status === "DETECTED" ? "#DC2626" : s.status === "UNDEFINED" ? "#D97706" : "#059669";
      const ptsLabel =
        s.contribution > 0
          ? `<span class="font-code-sm text-xs font-bold text-red-700 bg-red-50 border border-red-200 rounded px-2 py-0.5">+${s.contribution} pts</span>`
          : `<span class="font-code-sm text-[11px] font-semibold text-slate-500 bg-[#FAF8F5] border border-[#E6E0D6] rounded px-2 py-0.5">${esc(
              s.status
            )}</span>`;
      return `<div class="flex items-start gap-3 border border-[#E6E0D6] rounded p-3" style="border-left:3px solid ${borderCol}">
        <div class="flex-1">
          <div class="font-semibold text-sm text-slate-900">${esc(s.signal_id)}
            <span class="font-code-sm text-[10px] text-violet-700 bg-violet-50 border border-violet-200 rounded px-1.5 py-0.5 ml-1">${esc(
              s.modality.toUpperCase()
            )}</span>
          </div>
          <div class="text-xs text-slate-600 mt-0.5">${esc(s.summary)}</div>
        </div>
        ${ptsLabel}
      </div>`;
    })
    .join("");

  const stagesHtml = (story.stages || [])
    .map((st) => {
      const k = st.severity === "CRITICAL" || st.severity === "HIGH" ? "c" : st.severity === "MEDIUM" || st.severity === "UNDEFINED" ? "w" : "s";
      return `<div class="p-2.5 rounded-lg bg-[#FAF8F5] border border-[#E6E0D6]">
        <div class="flex items-center justify-between mb-1">
          <span class="font-code-sm text-[10px] text-slate-400 font-bold">STAGE 0${st.stage_number}</span>
          ${bdg(st.severity, k)}
        </div>
        <div class="font-headline-sm text-xs font-bold text-slate-900">${esc(st.stage_name)}</div>
        <div class="font-code-sm text-[10px] text-slate-600 mt-1 break-words">${esc(st.concrete_evidence)}</div>
      </div>`;
    })
    .join("");

  const radarBars = [
    ["Email Forensics", radar.email_forensics || 0],
    ["Domain Consistency", radar.domain_consistency || 0],
    ["NLP Coercion", radar.nlp_coercion || 0],
    ["Visual Spoofing", radar.visual_spoofing || 0],
    ["Credential Harvesting", radar.credential_harvesting || 0],
  ]
    .map(
      ([lbl, val]) => `<div>
      <div class="flex justify-between text-xs mb-1"><span>${lbl}</span><span class="font-code-sm font-bold">${val}/100</span></div>
      <div class="h-1.5 bg-[#EFECE6] rounded"><div class="h-1.5 rounded" style="width:${val}%;background:${val >= 65 ? "#DC2626" : val >= 35 ? "#D97706" : "#059669"}"></div></div>
    </div>`
    )
    .join("");

  const shotHtml = vis.annotated_screenshot_id
    ? `<div class="mt-4 bg-[#FAF8F5] border border-[#E6E0D6] rounded-lg p-3">
        <div class="font-label-sm text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Annotated Vision Overlay (${esc(
          vis.vision_backend
        )}${vis.form_classification ? " · Form: " + esc(vis.form_classification) : ""})</div>
        <img src="/api/v1/investigations/${encodeURIComponent(
          report.investigation_id
        )}/screenshot?annotated=true" class="max-h-72 rounded border border-[#E6E0D6] mx-auto" alt="Annotated screenshot">
      </div>`
    : "";

  const formsHtml =
    web.forms && web.forms.length
      ? `<div class="mt-4 bg-[#FAF8F5] border border-[#E6E0D6] rounded-lg p-3">
          <div class="font-label-sm text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Inspected DOM Forms (${web.forms.length})</div>
          ${web.forms
            .map(
              (f) => `<div class="font-code-sm text-xs bg-white border border-[#E6E0D6] rounded p-2 mb-1.5">
                <b>${esc(f.method)}</b> → <span class="text-blue-700 break-all">${esc(
                  f.resolved_action_url || "(self)"
                )}</span>
                ${f.has_password_input ? bdg("PASSWORD", "c") : ""}
                ${f.is_cross_domain_submission ? bdg("CROSS-DOMAIN SINK", "c") : ""}
              </div>`
            )
            .join("")}
        </div>`
      : "";

  return `<div class="bg-white border border-[#E6E0D6] rounded-xl p-5 shadow-sm">
    <div class="flex flex-wrap gap-6 items-center">
      <div class="relative w-28 h-28 shrink-0">
        <svg viewBox="0 0 36 36" class="w-28 h-28 -rotate-90">
          <circle cx="18" cy="18" r="15.9" fill="none" stroke="#EFECE6" stroke-width="3"/>
          <circle cx="18" cy="18" r="15.9" fill="none" stroke="${c}" stroke-width="3" stroke-dasharray="${item.score} 100" stroke-linecap="round"/>
        </svg>
        <div class="absolute inset-0 flex flex-col items-center justify-center">
          <b class="text-3xl" style="color:${c}">${item.score}</b>
          <span class="text-[10px] text-slate-500">OUT OF 100</span>
        </div>
      </div>
      <div class="flex-1 min-w-[260px]">
        <div class="flex flex-wrap items-center gap-2">
          ${bdg(item.v[0], item.v[2])}
          <span class="font-code-sm text-[11px] text-slate-500">${esc(item.id)} · ${esc(item.t)} UTC · ${item.ms}ms</span>
          <span class="font-code-sm text-[11px] px-2 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200">Confidence: ${Math.round(
            (cb.calibrated_confidence || 0) * 100
          )}%</span>
        </div>
        <h3 class="font-headline-md text-xl font-bold text-slate-900 mt-1">${esc(item.v[1])}</h3>
        <p class="font-code-sm text-xs text-slate-600 break-all mt-1">${esc(item.url)}</p>
        <p class="text-xs text-slate-700 mt-2 leading-relaxed">${esc(story.narrative_summary || "")}</p>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-2 mt-3 text-xs">
          <div class="bg-[#F8F6F0] border border-[#E6E0D6] rounded p-2"><div class="text-slate-500 text-[10px] uppercase">Journey</div><div class="font-code-sm font-semibold">${esc(
            report.journey_type
          )}</div></div>
          <div class="bg-[#F8F6F0] border border-[#E6E0D6] rounded p-2"><div class="text-slate-500 text-[10px] uppercase">NLP Backend</div><div class="font-code-sm font-semibold">${esc(
            nlp.present ? nlp.model_backend + (nlp.distilbert_prediction ? ` (${nlp.distilbert_prediction})` : "") : "skipped"
          )}</div></div>
          <div class="bg-[#F8F6F0] border border-[#E6E0D6] rounded p-2"><div class="text-slate-500 text-[10px] uppercase">Web Sandbox</div><div class="font-code-sm font-semibold">${esc(
            web.capture_status || "UNDEFINED"
          )}</div></div>
          <div class="bg-[#F8F6F0] border border-[#E6E0D6] rounded p-2"><div class="text-slate-500 text-[10px] uppercase">Domain Entropy</div><div class="font-code-sm font-semibold">${
            targetDom.subdomain_entropy ?? 0
          }</div></div>
        </div>
      </div>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
      <div class="bg-[#FAF8F5] border border-[#E6E0D6] rounded-lg p-3 space-y-2">
        <div class="font-label-sm text-[10px] uppercase tracking-wider text-slate-500 font-bold">Multimodal Risk Radar</div>
        ${radarBars}
      </div>
      <div class="bg-[#FAF8F5] border border-[#E6E0D6] rounded-lg p-3 text-xs space-y-1.5">
        <div class="font-label-sm text-[10px] uppercase tracking-wider text-slate-500 font-bold">Evidence Confidence Boundary</div>
        <div>Evaluated: <b>${esc((cb.modalities_evaluated || []).join(", ") || "none")}</b></div>
        <div>Missing / Undefined: <b>${esc((cb.modalities_missing || []).join(", ") || "none")}</b></div>
        <div>Corroborated Factors (+${tf.corroboration_bonus || 0} pts): <b>${esc(
    (tf.corroborated_factors || []).join(" · ") || "None"
  )}</b></div>
        ${email.present ? `<div>Auth (SPF/DKIM/DMARC): <b>${esc(email.auth?.spf)} / ${esc(email.auth?.dkim)} / ${esc(email.auth?.dmarc)}</b></div>` : ""}
        <div class="text-[11px] text-slate-500 pt-1">${esc(cb.boundary_note || "")}</div>
      </div>
    </div>
    <div class="mt-4 grid gap-2">${signalsHtml}</div>
    ${formsHtml}
    ${shotHtml}
    <div class="mt-4">
      <div class="font-label-sm text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">7-Stage Attack Story (${esc(
        story.generator_backend || "deterministic_grounded"
      )})</div>
      <div class="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2">${stagesHtml}</div>
    </div>
  </div>`;
}

function renderReportIntoDashboard(item) {
  let box = $("#live-result");
  if (!box) {
    box = document.createElement("div");
    box.id = "live-result";
    const a = $("#scan-mode-tabs");
    (a.closest("section") || a.parentElement).after(box);
  }
  box.innerHTML = card(item);
  box.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function runScan(raw) {
  const u = String(raw || "").trim();
  if (!u) return alert("Enter a URL or domain first.");
  const normalized = /^[a-z]+:\/\//i.test(u) ? u : `http://${u}`;
  go("threat-scanner");
  const inp = $("#target-url-input");
  if (inp) inp.value = normalized;
  toast("Running multimodal backend scan…");
  try {
    const { item } = await analyzeWithBackend({ target_url: normalized });
    renderReportIntoDashboard(item);
    toast(`Scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    alert(e.message || "Scan failed");
  }
}

async function runEmailScan(rawEml) {
  go("threat-scanner");
  toast("Analyzing email with DistilBERT & RFC-5322 Forensics…");
  try {
    const { item } = await analyzeWithBackend({ raw_eml: rawEml });
    renderReportIntoDashboard(item);
    toast(`Email scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    alert(e.message || "Email scan failed");
  }
}

async function runVisualScan(file, landingUrl) {
  go("threat-scanner");
  toast("Running YOLO11n Form Detector + RTMDet-M Vision pipeline…");
  try {
    const fd = new FormData();
    fd.append("screenshot_file", file);
    if (landingUrl) fd.append("target_url", landingUrl);
    const liveSandboxEl = $("#opt-deep-sandbox");
    const liveDnsEl = $("#opt-live-dns");
    fd.append("enable_web_sandbox", liveSandboxEl ? String(liveSandboxEl.checked) : "false");
    fd.append("enable_live_dns", liveDnsEl ? String(liveDnsEl.checked) : "false");
    fd.append("enable_slm", "true");

    const resp = await fetch("/api/v1/analyze/multipart", { method: "POST", body: fd });
    const report = await resp.json();
    if (!resp.ok) throw new Error(report.detail || "Visual scan failed");
    currentReport = report;
    const item = mapReportToSummary(report);
    hist = [item, ...hist.filter((x) => x.id !== item.id)];
    renderReportIntoDashboard(item);

    const imgEl = $("#visual-preview-img");
    if (imgEl && report.vision_analysis?.annotated_screenshot_id) {
      imgEl.src = `/api/v1/investigations/${encodeURIComponent(report.investigation_id)}/screenshot?annotated=true`;
    }
    const infoEl = $("#visual-preview-info");
    if (infoEl && report.vision_analysis) {
      const v = report.vision_analysis;
      infoEl.innerHTML = `<span class="font-label-sm text-[10px] text-red-600 uppercase tracking-wider font-bold">${esc(
        v.vision_backend
      )}</span>
      <p class="font-headline-sm text-sm font-semibold text-slate-900">Brand: ${esc(
        v.detected_primary_brand || "None detected"
      )} (${Math.round((v.detected_brand_confidence || 0) * 100)}%) · Form: ${esc(v.form_classification || (v.visual_crp_detected ? "credential_form" : "none"))}</p>
      <p class="font-body-sm text-xs text-slate-600">${esc(
        v.brand_domain_mismatch_reason || "Vision inference complete and persisted to SQLite."
      )}</p>`;
    }
    toast(`Visual scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    alert(e.message || "Visual scan failed");
  }
}

const V = {
  overview() {
    return pg("Overview", "Live telemetry from SQLite investigations database.", `<div id="ov-body" class="text-sm text-slate-500">Loading live metrics…</div>`);
  },
  "nlp-evidence-analysis"() {
    return pg(
      "NLP Evidence Analysis",
      "Analyze email or webpage copy with fine-tuned DistilBERT (wizm0hit/lookalike-distilbert-phishing) & EvidenceDetector.",
      bx(
        "Input",
        ta(
          "nlp-in",
          "Paste message text…",
          "Your account has been restricted. Verify your identity immediately within 24 hours or it will be suspended."
        ) +
          '<div class="mt-3">' +
          btn("nlp-go", "Analyze with DistilBERT") +
          "</div>"
      ) + '<div id="nlp-out"></div>'
    );
  },
  "brand-intelligence"() {
    return pg(
      "Brand Intelligence",
      "Monitored brand registry, live lookalike checks, and Logo Detection (RTMDet-M + YOLO11n + Brand Palettes).",
      bx(
        "Check a domain",
        `<div class="flex gap-2"><input id="br-in" class="flex-1 border border-[#E6E0D6] rounded px-3 py-2 font-code-sm text-sm" placeholder="e.g. paypa1-secure.com"/>${btn(
          "br-go",
          "Check"
        )}</div><div id="br-out" class="mt-3 text-sm"></div>`
      ) + '<div id="br-table">Loading monitored brands…</div>'
    );
  },
  "threat-intelligence"() {
    return pg(
      "Threat Intelligence",
      "Persistent IOC feed, SQLite policy lists, and STIX 2.1 bundle export.",
      `<div id="ti-body" class="text-sm text-slate-500">Loading threat intelligence from database…</div>`
    );
  },
  "model-performance"() {
    return pg(
      "Model Performance",
      "Live status and benchmark metrics for DistilBERT, YOLO11n, RTMDet-M (609 classes), and Multimodal Fusion.",
      `<div id="mp-body" class="text-sm text-slate-500">Loading model telemetry…</div>`
    );
  },
  "scan-history"() {
    return pg(
      "Scan History",
      "Persistent investigation queue from SQLite. Click any row to load its full forensic report.",
      `<div id="sh-body" class="text-sm text-slate-500">Loading investigation history…</div>`
    );
  },
  settings() {
    return pg(
      "Settings",
      "Tune detection sensitivity (persisted in SQLite system_settings).",
      bx(
        "Sensitivity Offset",
        '<input id="st" type="range" min="-5" max="5" value="' +
          sens +
          '" class="w-64"> <span id="stv" class="font-code-sm text-xs">' +
          (sens > 0 ? "+" : "") +
          sens +
          '</span><p class="text-xs text-slate-500 mt-2">Adds or removes 5 risk points per step on every backend investigation.</p>'
      )
    );
  },
};

const BIND = {
  async overview() {
    await refreshHistoryFromDb();
    let stats = { total_investigations: hist.length, average_latency_ms: 0, by_severity: {} };
    try {
      stats = await apiJson("/api/v1/investigations/stats");
    } catch (_) {}
    const crit = (stats.by_severity?.CRITICAL || 0) + (stats.by_severity?.HIGH || 0);
    const susp = stats.by_severity?.MEDIUM || 0;
    const avgScore = hist.length ? Math.round(hist.reduce((a, r) => a + r.score, 0) / hist.length) : 0;
    $("#ov-body").innerHTML =
      `<div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">${[
        ["Total scans (DB)", stats.total_investigations],
        ["Critical / High", crit],
        ["Medium / Suspicious", susp],
        ["Avg risk score", avgScore],
      ]
        .map(
          (x) =>
            `<div class="bg-white border border-[#E6E0D6] rounded-xl p-4"><div class="text-[11px] uppercase text-slate-500">${x[0]}</div><div class="font-headline-lg text-3xl font-bold text-slate-900">${x[1]}</div></div>`
        )
        .join("")}</div>` +
      bx(
        "Recent investigations",
        hist.length ? tbl(["ID", "Target", "Score", "Severity", "Time"], hist.slice(0, 8).map(rowH)) : '<p class="text-sm text-slate-500">No scans in database yet — run Quick Scan.</p>'
      ) +
      btn("ov-scan", "Run Quick Scan");
    $("#ov-scan").onclick = quick;
  },
  "nlp-evidence-analysis"() {
    $("#nlp-go").onclick = async () => {
      const txt = $("#nlp-in").value;
      if (!txt.trim()) return;
      $("#nlp-out").innerHTML = bx("Running DistilBERT…", '<p class="text-xs text-slate-500">Evaluating text on backend…</p>');
      try {
        const res = await apiJson("/api/v1/nlp/analyze", {
          method: "POST",
          body: JSON.stringify({ text: txt }),
        });
        const k = res.overall_nlp_risk >= 0.6 ? "c" : res.overall_nlp_risk >= 0.3 ? "w" : "s";
        const distil = res.distilbert_prediction
          ? `DistilBERT: ${bdg(res.distilbert_prediction, res.distilbert_prediction === "PHISHING" ? "c" : "s")} <span class="font-code-sm text-xs">(${Math.round(
              (res.distilbert_confidence || 0) * 100
            )}% conf)</span> · `
          : "";
        const phrases = (res.evidence_phrases || []).length
          ? res.evidence_phrases
              .map(
                (p) =>
                  `<span class="font-code-sm text-xs bg-amber-50 border border-amber-200 rounded px-2 py-0.5">“${esc(
                    p.phrase
                  )}” (${esc(p.category)})</span>`
              )
              .join("")
          : '<span class="text-xs text-slate-500">No predefined evidence phrases triggered.</span>';
        $("#nlp-out").innerHTML = bx(
          `Result (${esc(res.model_backend)} · ${res.latency_ms}ms)`,
          `<div class="text-sm mb-2">${distil}Overall NLP Risk: <b class="font-code-sm">${res.overall_nlp_risk}</b> ${bdg(
            res.intent_label,
            k
          )}</div>
          <div class="grid grid-cols-2 md:grid-cols-4 gap-2 my-3 text-xs font-code-sm">
            <div class="bg-[#FAF8F5] border border-[#E6E0D6] p-2 rounded">Urgency: <b>${res.urgency_score}</b></div>
            <div class="bg-[#FAF8F5] border border-[#E6E0D6] p-2 rounded">Coercion: <b>${res.coercion_score}</b></div>
            <div class="bg-[#FAF8F5] border border-[#E6E0D6] p-2 rounded">Cred Prompt: <b>${res.credential_prompt_score}</b></div>
            <div class="bg-[#FAF8F5] border border-[#E6E0D6] p-2 rounded">Financial: <b>${res.financial_prompt_score}</b></div>
          </div>
          <div class="flex flex-wrap gap-2">${phrases}</div>`
        );
      } catch (e) {
        $("#nlp-out").innerHTML = bx("Error", `<span class="text-red-700 text-sm">${esc(e.message)}</span>`);
      }
    };
  },
  async "brand-intelligence"() {
    $("#br-go").onclick = async () => {
      const val = ($("#br-in").value || "").trim();
      if (!val) return;
      try {
        const d = await apiJson("/api/v1/domain/check", {
          method: "POST",
          body: JSON.stringify({ domain_or_url: val }),
        });
        if (d.typosquat_match && d.typosquat_match.is_lookalike) {
          $("#br-out").innerHTML =
            bdg(`LOOKALIKE (${d.typosquat_match.technique.toUpperCase()})`, "c") +
            ` <b>${esc(d.registered_domain)}</b> impersonates <b>${esc(d.typosquat_match.target_brand)}</b> (official: ${esc(
              d.typosquat_match.official_domain
            )}, risk ${(d.domain_risk_score * 100).toFixed(0)}%).`;
        } else {
          $("#br-out").innerHTML =
            bdg(d.domain_risk_score >= 0.35 ? "SUSPICIOUS" : "NO LOOKALIKE", d.domain_risk_score >= 0.35 ? "w" : "s") +
            ` ${esc(d.registered_domain || d.host)} · flags: ${esc((d.flags || []).join(", ") || "none")}`;
        }
      } catch (e) {
        $("#br-out").innerHTML = `<span class="text-red-700">${esc(e.message)}</span>`;
      }
    };
    try {
      const data = await apiJson("/api/v1/brands");
      $("#br-table").innerHTML = bx(
        "Monitored brands (Registry + SQLite hits)",
        tbl(
          ["Brand", "Official domains", "Impersonation hits"],
          data.brands.map((b) => [
            esc(b.name),
            `<span class="font-code-sm text-xs">${esc(b.official_domains.slice(0, 3).join(", "))}</span>`,
            `<span class="font-code-sm font-bold">${b.impersonation_hits}</span>`,
          ])
        )
      );
    } catch (_) {}
  },
  async "threat-intelligence"() {
    await refreshHistoryFromDb();
    await refreshPoliciesFromDb();
    const ioc = hist.filter((r) => r.score >= 45);
    const stixPreview =
      currentReport && currentReport.investigation_id
        ? JSON.stringify(await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/export?format=stix`), null, 2)
        : JSON.stringify(
            {
              type: "bundle",
              spec_version: "2.1",
              objects: ioc.map((r) => ({
                type: "indicator",
                pattern: `[domain-name:value = '${r.host}']`,
                labels: [r.v[0].toLowerCase()],
                confidence: r.score,
              })),
            },
            null,
            2
          );
    $("#ti-body").innerHTML =
      bx(
        "IOC feed (DB Investigations score ≥ 45)",
        ioc.length
          ? tbl(
              ["Indicator", "Type", "Score", "Severity"],
              ioc.map((r) => [`<span class="font-code-sm text-xs">${esc(r.host)}</span>`, "domain", r.score, bdg(r.v[0], r.v[2])])
            )
          : '<p class="text-sm text-slate-500">No high-risk indicators recorded yet.</p>'
      ) +
      bx(
        "Persisted Analyst Domain Policies (SQLite)",
        [
          ["Quarantined", policyCache.QUARANTINED],
          ["Whitelisted", policyCache.WHITELISTED],
          ["False Positives", policyCache.FALSE_POSITIVE],
        ]
          .map(
            ([label, list]) =>
              `<div class="text-sm mb-1.5"><b>${label}:</b> <span class="font-code-sm text-xs">${
                list.length ? list.map(esc).join(", ") : "none"
              }</span></div>`
          )
          .join("")
      ) +
      bx("STIX 2.1 Bundle", `<pre class="bg-[#EFECE6] border border-[#E2DDD5] rounded p-3 font-code-sm text-xs overflow-x-auto max-h-80">${esc(stixPreview)}</pre>`);
  },
  async "model-performance"() {
    try {
      const data = await apiJson("/api/v1/models/metrics");
      $("#mp-body").innerHTML =
        bx(
          `Active Runtime Backends: NLP=${esc(data.active_backends.nlp)} · Vision=${esc(data.active_backends.vision)}`,
          data.models
            .map((m) => {
              const barPct = Math.round((m.f1_score || m.map50 || (m.active ? 1.0 : 0.4)) * 100);
              const statsTxt = m.f1_score
                ? `Acc ${(m.accuracy * 100).toFixed(2)}% · F1 ${(m.f1_score * 100).toFixed(2)}%`
                : m.map50
                ? `P ${m.precision} · R ${m.recall} · mAP@50 ${m.map50}`
                : m.classes
                ? `${m.classes} classes (${m.input_size})`
                : `${m.modalities.length} modalities`;
              return `<div class="mb-4">
                <div class="flex flex-wrap justify-between items-center text-sm mb-1">
                  <span class="font-semibold text-slate-900">${esc(m.name)} ${bdg(m.active ? "ACTIVE" : "STANDBY", m.active ? "s" : "w")}</span>
                  <span class="font-code-sm text-xs text-slate-600">${esc(statsTxt)}</span>
                </div>
                <div class="text-xs text-slate-500 mb-1">${esc(m.role)} · ${esc(m.dataset || "")}</div>
                <div class="h-2 bg-[#EFECE6] rounded"><div class="h-2 rounded" style="width:${barPct}%;background:#7C3AED"></div></div>
              </div>`;
            })
            .join("")
        );
    } catch (e) {
      $("#mp-body").innerHTML = bx("Error", esc(e.message));
    }
  },
  async "scan-history"() {
    await refreshHistoryFromDb();
    $("#sh-body").innerHTML = bx(
      "Database investigations",
      hist.length
        ? tbl(["ID", "Target", "Score", "Severity", "Time"], hist.map(rowH)).replace(
            /<tr class="border-t/g,
            '<tr data-h class="cursor-pointer border-t'
          ) +
            '<div class="mt-3">' +
            btn("h-clr", "Clear history (DB)", "border border-[#E6E0D6] text-slate-700") +
            "</div>"
        : '<p class="text-sm text-slate-500">No investigations in database.</p>'
    );
    const clr = $("#h-clr");
    if (clr) {
      clr.onclick = async () => {
        await apiJson("/api/v1/investigations", { method: "DELETE" });
        hist = [];
        currentReport = null;
        go("scan-history");
        toast("Cleared investigation history from database.");
      };
    }
    $$("[data-h]").forEach((tr, i) => {
      tr.onclick = async () => {
        try {
          const report = await apiJson(`/api/v1/investigations/${encodeURIComponent(hist[i].id)}`);
          currentReport = report;
          const item = mapReportToSummary(report);
          go("threat-scanner");
          renderReportIntoDashboard(item);
        } catch (e) {
          toast(e.message);
        }
      };
    });
  },
  async settings() {
    await refreshSettingsFromDb();
    const st = $("#st");
    const stv = $("#stv");
    st.value = sens;
    stv.textContent = (sens > 0 ? "+" : "") + sens;
    st.onchange = async (e) => {
      sens = +e.target.value;
      stv.textContent = (sens > 0 ? "+" : "") + sens;
      try {
        await apiJson("/api/v1/settings", {
          method: "PATCH",
          body: JSON.stringify({ sensitivity_offset: sens }),
        });
        toast(`Saved sensitivity offset (${sens > 0 ? "+" : ""}${sens}) to SQLite.`);
      } catch (err) {
        toast(err.message);
      }
    };
    st.oninput = (e) => {
      stv.textContent = (+e.target.value > 0 ? "+" : "") + e.target.value;
    };
  },
};
