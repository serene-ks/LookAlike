// Unified LookAlike Frontend State, API Helpers, and Multimodal Report Adapter
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let sens = 0;
let hist = [];
let cur = "threat-scanner";
let currentReport = null;
let policyCache = { QUARANTINED: [], WHITELISTED: [], FALSE_POSITIVE: [] };

const BR = {
  apple: "apple.com",
  paypal: "paypal.com",
  microsoft: "microsoft.com",
  google: "google.com",
  amazon: "amazon.com",
  meta: "facebook.com",
  netflix: "netflix.com",
  linkedin: "linkedin.com",
  dropbox: "dropbox.com",
  docusign: "docusign.com",
  chase: "chase.com",
  "hdfc bank": "hdfcbank.com",
  "state bank of india": "sbi.co.in",
  adobe: "adobe.com",
  github: "github.com",
};

async function apiJson(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  let data = {};
  try {
    data = await resp.json();
  } catch (_) {}
  if (!resp.ok) {
    throw new Error(data.detail || data.error || `API error (${resp.status})`);
  }
  return data;
}

function severityKey(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "c";
  if (s === "MEDIUM" || s === "LOW" || s === "SUSPICIOUS") return "w";
  return "s";
}

function extractHostClient(raw) {
  try {
    const u = /^[a-z]+:\/\//i.test(raw) ? raw : `http://${raw}`;
    return new URL(u).hostname.toLowerCase();
  } catch (_) {
    return String(raw || "").trim().toLowerCase();
  }
}

function mapReportToSummary(report) {
  const tf = report.threat_fusion || {};
  const dom = report.domain_analysis || {};
  const web = report.web_sandbox || {};
  const primary = dom.primary_target_domain || dom.sender_domain_detail || {};
  const targetUrl =
    web.final_url ||
    web.initial_url ||
    primary.url_or_domain ||
    (report.email_forensics && report.email_forensics.subject) ||
    "Artifact";
  const host =
    web.final_host ||
    primary.registered_domain ||
    primary.host ||
    extractHostClient(targetUrl) ||
    "artifact";
  return {
    id: report.investigation_id,
    url: targetUrl,
    host,
    score: tf.threat_score ?? 0,
    v: [tf.severity || "BENIGN", tf.primary_classification || "Assessment Complete", severityKey(tf.severity)],
    ms: Math.round(report.total_latency_ms || 0),
    t: String(report.created_at || new Date().toISOString()).replace("T", " ").slice(0, 19),
    report,
  };
}

async function refreshHistoryFromDb() {
  try {
    const rows = await apiJson("/api/v1/investigations?limit=50");
    hist = rows.map((r) => ({
      id: r.investigation_id,
      url: r.subject_or_target,
      host: extractHostClient(r.subject_or_target) || r.subject_or_target,
      score: r.threat_score,
      v: [r.severity, r.primary_classification, severityKey(r.severity)],
      ms: Math.round(r.total_latency_ms || 0),
      t: String(r.created_at || "").replace("T", " ").slice(0, 19),
      verdict: r.verdict,
      journey: r.journey_type,
    }));
  } catch (_) {}
}

async function refreshPoliciesFromDb() {
  try {
    const rows = await apiJson("/api/v1/policies");
    policyCache = { QUARANTINED: [], WHITELISTED: [], FALSE_POSITIVE: [] };
    rows.forEach((p) => {
      if (policyCache[p.policy_type]) policyCache[p.policy_type].push(p.domain);
    });
  } catch (_) {}
}

async function refreshSettingsFromDb() {
  try {
    const cfg = await apiJson("/api/v1/settings");
    sens = Number(cfg.sensitivity_offset || 0);
  } catch (_) {}
}

async function refreshCapabilitiesBadge() {
  try {
    const cap = await apiJson("/api/v1/capabilities");
    const badge = document.querySelector("header .bg-emerald-50 span:last-child");
    if (badge) {
      badge.textContent = `Active · ${cap.nlp_backend} · ${cap.vision_backend}`;
    }
  } catch (_) {}
}

async function analyzeWithBackend(payload) {
  const liveSandboxEl = $("#opt-deep-sandbox");
  const liveDnsEl = $("#opt-live-dns");
  const body = {
    enable_web_sandbox: liveSandboxEl ? liveSandboxEl.checked : true,
    enable_live_dns: liveDnsEl ? liveDnsEl.checked : true,
    enable_slm: true,
    ...payload,
  };
  const report = await apiJson("/api/v1/analyze", {
    method: "POST",
    body: JSON.stringify(body),
  });
  currentReport = report;
  const item = mapReportToSummary(report);
  hist = [item, ...hist.filter((x) => x.id !== item.id)];
  return { report, item };
}
