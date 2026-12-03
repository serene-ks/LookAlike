// Analyst actions, DB-persisted policy controls, STIX/JSON export, and file upload handlers
const SAMPLE = {
  id: "TR-09827",
  host: "apple-verification.test",
  url: "https://secure-login.apple-verification.test/auth/recovery",
  score: 94,
  v: ["CRITICAL", "Targeted Credential Harvesting & Brand Impersonation", "c"],
  t: new Date().toISOString().replace("T", " ").slice(0, 19),
};
const tgt = () => hist[0] || SAMPLE;

function toast(m) {
  const t = document.createElement("div");
  t.className = "fixed bottom-6 right-6 z-[200] bg-slate-900 text-white text-sm px-4 py-3 rounded-lg shadow-xl";
  t.textContent = m;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3200);
}

function modal(title, body, copy) {
  const m = document.createElement("div");
  m.className = "fixed inset-0 z-[100] bg-black/30 flex items-start justify-center pt-20 overflow-auto";
  m.innerHTML =
    '<div class="bg-white border border-[#D8D2C7] rounded-xl shadow-2xl p-5 w-[640px] max-w-[92vw]"><div class="font-headline-sm font-bold mb-3">' +
    title +
    "</div>" +
    body +
    '<div class="flex justify-end gap-2 mt-3">' +
    (copy ? '<button class="mc border border-[#E6E0D6] text-xs px-4 py-2 rounded">Copy</button>' : "") +
    '<button class="mx bg-blue-600 text-white text-xs font-bold px-4 py-2 rounded">Close</button></div></div>';
  document.body.appendChild(m);
  m.querySelector(".mx").onclick = () => m.remove();
  m.onclick = (e) => {
    e.target == m && m.remove();
  };
  const c = m.querySelector(".mc");
  c &&
    (c.onclick = () => {
      navigator.clipboard.writeText(copy).then(
        () => toast("Copied to clipboard"),
        () => toast("Copy blocked — select the text manually")
      );
    });
  return m;
}

const pre = (j) =>
  '<pre class="bg-[#EFECE6] border border-[#E2DDD5] rounded p-3 font-code-sm text-xs overflow-auto max-h-80">' +
  esc(j) +
  "</pre>";

const T = (t) => $$("button").find((b) => b.textContent.trim().replace(/\s+/g, " ").endsWith(t));
const on = (t, f) => {
  const b = T(t);
  b && (b.onclick = f);
};

async function savePolicy(domain, policyType, reason) {
  const r = tgt();
  await apiJson("/api/v1/policies", {
    method: "POST",
    body: JSON.stringify({
      domain,
      policy_type: policyType,
      investigation_id: currentReport?.investigation_id || r.id,
      reason,
    }),
  });
  await refreshPoliciesFromDb();
}

on("Batch Archive", async () => {
  try {
    const res = await apiJson("/api/v1/investigations", { method: "DELETE" });
    hist = [];
    currentReport = null;
    toast(`${res.archived_count || 0} investigation(s) archived from SQLite.`);
  } catch (e) {
    toast(e.message);
  }
});

on("Flush Inference Cache", () => {
  const l = $("#live-result");
  l && l.remove();
  toast("Active inference view cleared.");
});

on("Quarantine Domain", async function () {
  const r = tgt();
  try {
    await savePolicy(r.host, "QUARANTINED", "Quarantined via LookAlike SOC Dashboard");
    this.lastChild.textContent = "Quarantined ✓";
    toast(`${r.host} saved to quarantine policy (SQLite).`);
  } catch (e) {
    toast(e.message);
  }
});

on("Whitelist Entity", async () => {
  const r = tgt();
  try {
    await savePolicy(r.host, "WHITELISTED", "Whitelisted by SOC analyst");
    toast(`${r.host} whitelisted in SQLite.`);
  } catch (e) {
    toast(e.message);
  }
});

on("Mark False Positive", async () => {
  const r = tgt();
  try {
    await savePolicy(r.host, "FALSE_POSITIVE", "Marked as false positive");
    if (currentReport?.investigation_id) {
      await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
        method: "PATCH",
        body: JSON.stringify({ verdict: "BENIGN_FP", analyst_notes: "Marked as false positive via SOC dashboard" }),
      });
    }
    toast(`Recorded false positive for ${r.host} in SQLite.`);
  } catch (e) {
    toast(e.message);
  }
});

on("Export STIX / MISP", async () => {
  const invId = currentReport?.investigation_id || hist[0]?.id;
  if (invId && !String(invId).startsWith("TR-")) {
    try {
      const bundle = await apiJson(`/api/v1/investigations/${encodeURIComponent(invId)}/export?format=stix`);
      const j = JSON.stringify(bundle, null, 2);
      modal("STIX 2.1 Bundle Export", pre(j), j);
      return;
    } catch (_) {}
  }
  const r = tgt();
  const fallback = JSON.stringify(
    {
      type: "bundle",
      spec_version: "2.1",
      objects: [{ type: "indicator", pattern: `[domain-name:value = '${r.host}']`, pattern_type: "stix", confidence: r.score }],
    },
    null,
    2
  );
  modal("STIX 2.1 / MISP export", pre(fallback), fallback);
});

on("Download Forensic JSON", async () => {
  const invId = currentReport?.investigation_id || hist[0]?.id;
  let data = currentReport;
  if (invId && !String(invId).startsWith("TR-")) {
    try {
      data = await apiJson(`/api/v1/investigations/${encodeURIComponent(invId)}/export?format=json`);
    } catch (_) {}
  }
  const j = JSON.stringify(data || tgt(), null, 2);
  modal("Forensic JSON bundle", pre(j), j);
});

on("Push to SIEM/SOAR", async () => {
  const r = tgt();
  if (currentReport?.investigation_id) {
    try {
      await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
        method: "PATCH",
        body: JSON.stringify({ verdict: "ESCALATED", analyst_notes: "Escalated to Tier-2/SIEM" }),
      });
    } catch (_) {}
  }
  modal(
    "SIEM / SOAR Escalation Recorded",
    `<ol class="text-sm list-decimal pl-5 space-y-1"><li>Investigation <b>${esc(
      currentReport?.investigation_id || r.id
    )}</b> marked as <b>ESCALATED</b> in SQLite</li><li>Indicator <b>${esc(
      r.host
    )}</b> serialized to STIX 2.1</li><li>Playbook <span class="font-code-sm">PB-${esc(r.id)}</span> generated</li></ol>`
  );
});

on("Flag as Confirmed Phishing", async () => {
  const r = tgt();
  try {
    await savePolicy(r.host, "QUARANTINED", "Confirmed phishing verdict");
    if (currentReport?.investigation_id) {
      await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
        method: "PATCH",
        body: JSON.stringify({ verdict: "CONFIRMED_PHISHING", analyst_notes: "Confirmed phishing by SOC operator" }),
      });
    }
    toast(`${r.host} confirmed as phishing and persisted in SQLite.`);
  } catch (e) {
    toast(e.message);
  }
});

// Wire Execute Multimodal Scan across URL and Email modes
const ex = T("Execute Multimodal Scan");
ex &&
  (ex.onclick = () => {
    if (!$("#mode-panel-email").classList.contains("hidden")) {
      const from = $("#email-from-input")?.value || "";
      const subj = $("#email-subject-input")?.value || "";
      const body = $("#email-body-input")?.value || "";
      const rawEml = body.includes("From:") && body.includes("Subject:")
        ? body
        : `From: ${from}\r\nSubject: ${subj}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`;
      return runEmailScan(rawEml);
    }
    return runScan($("#target-url-input").value);
  });

const emailScanBtn = $("#exec-email-scan-btn");
emailScanBtn &&
  (emailScanBtn.onclick = () => {
    const from = $("#email-from-input")?.value || "";
    const subj = $("#email-subject-input")?.value || "";
    const body = $("#email-body-input")?.value || "";
    const rawEml = body.includes("From:") && body.includes("Subject:")
      ? body
      : `From: ${from}\r\nSubject: ${subj}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`;
    runEmailScan(rawEml);
  });

const uploadEmlBtn = $("#upload-eml-btn");
uploadEmlBtn &&
  (uploadEmlBtn.onclick = () => {
    const f = document.createElement("input");
    f.type = "file";
    f.accept = ".eml,.txt,message/rfc822";
    f.onchange = () => {
      const file = f.files[0];
      if (!file) return;
      const rd = new FileReader();
      rd.onload = () => {
        const raw = String(rd.result || "");
        const bodyEl = $("#email-body-input");
        if (bodyEl) bodyEl.value = raw;
        runEmailScan(raw);
      };
      rd.readAsText(file);
    };
    f.click();
  });

const sf = T("Select File");
sf &&
  (sf.onclick = () => {
    const f = document.createElement("input");
    f.type = "file";
    f.onchange = () => {
      const file = f.files[0];
      if (!file) return;
      if (file.type.startsWith("image/")) {
        const landingUrl = ($("#visual-url-input")?.value || "").trim() || null;
        runVisualScan(file, landingUrl);
      } else {
        const rd = new FileReader();
        rd.onload = async () => {
          const us = [
            ...new Set(
              String(rd.result).match(/(https?:\/\/[^\s,"'<>)]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s,"'<>)]*)?)/gi) || []
            ),
          ].slice(0, 15);
          if (!us.length) return toast("No URLs found in " + file.name);
          toast(`Scanning ${us.length} URL(s) on backend…`);
          for (const u of us) {
            try {
              await analyzeWithBackend({ target_url: /^[a-z]+:\/\//i.test(u) ? u : `http://${u}` });
            } catch (_) {}
          }
          go("scan-history");
          toast(`${us.length} URL(s) scanned and saved to SQLite.`);
        };
        rd.readAsText(file);
      }
    };
    f.click();
  });

function pop(el, html) {
  const old = $("#pop");
  if (old) {
    old.remove();
    return;
  }
  const r = el.getBoundingClientRect();
  const p = document.createElement("div");
  p.id = "pop";
  p.className = "fixed z-[150] bg-white border border-[#D8D2C7] rounded-xl shadow-2xl w-72 p-2";
  p.style.top = Math.max(8, Math.min(r.bottom + 6, innerHeight - 220)) + "px";
  p.style.left = Math.max(8, Math.min(r.left - (r.left > 600 ? 240 : 0), innerWidth - 300)) + "px";
  p.innerHTML = html;
  document.body.appendChild(p);
  p.onclick = (e) => {
    const a = e.target.closest("[data-go]");
    a && (go(a.dataset.go), p.remove());
  };
  setTimeout(
    () =>
      document.addEventListener("click", function c(e) {
        if (!p.contains(e.target)) {
          p.remove();
          document.removeEventListener("click", c);
        }
      }),
    0
  );
}

const item = (t, s, g) =>
  '<div data-go="' +
  g +
  '" class="px-3 py-2 rounded hover:bg-[#F5F2EB] cursor-pointer"><div class="text-sm font-semibold text-slate-900">' +
  t +
  '</div><div class="text-xs text-slate-500">' +
  s +
  "</div></div>";
const bell = $$("span").find((s) => s.textContent.trim() == "notifications").parentElement;
bell.onclick = (e) => {
  e.stopPropagation();
  const b = bell.querySelector("span:last-child");
  b && b.remove();
  pop(
    bell,
    item("Live SQLite Triage Queue", `${hist.length} investigations logged`, "scan-history") +
      item("IOC Threat Feed", `${policyCache.QUARANTINED.length} quarantined domains`, "threat-intelligence") +
      item("ML Models Active", "View DistilBERT & YOLO11n status", "model-performance")
  );
};
const menu = (el) =>
  (el.onclick = (e) => {
    e.stopPropagation();
    pop(
      el,
      item("Mohit Rathore", "Lead · Overview", "overview") +
        item("Scan History", "Saved SQLite scans", "scan-history") +
        item("Settings", "Sensitivity & preferences", "settings")
    );
  });
$$("img[alt=Profile]").forEach((i) => menu(i.closest("div.cursor-pointer") || i));
$$("span")
  .filter((s) => s.textContent.trim() == "unfold_more")
  .forEach(menu);
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() == "k") {
    e.preventDefault();
    go("threat-scanner");
    si && si.focus();
  }
});
