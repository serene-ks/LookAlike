// Source inspection: /api/source on FastAPI fetches HTML safely (SSRF-guarded) & inspects forms/scripts
async function fetchSource(u) {
  const r = await fetch("/api/source?url=" + encodeURIComponent(u));
  let j = {};
  try {
    j = await r.json();
  } catch (_) {}
  if (!r.ok) throw new Error(j.detail || j.error || "API error " + r.status);
  return j;
}

function srcAnalyze(d) {
  const doc = new DOMParser().parseFromString(d.html, "text/html");
  let fin;
  try {
    fin = new URL(d.url);
  } catch (_) {
    fin = new URL("http://x");
  }
  const forms = [...doc.querySelectorAll("form")];
  let pw = false,
    cross = false;
  const fh = forms.map((f) => {
    let abs = fin.href;
    try {
      abs = new URL(f.getAttribute("action") || "", fin).href;
    } catch (_) {}
    const x = new URL(abs, fin).hostname !== fin.hostname;
    const p = f.querySelectorAll("input[type=password]").length;
    const hid = f.querySelectorAll("input[type=hidden]").length;
    if (p) {
      pw = true;
      x && (cross = true);
    }
    return bx(
      "Form → " + esc(abs),
      (p ? bdg("PASSWORD FIELD", "c") : bdg("NO PASSWORD", "s")) +
        " " +
        (x ? bdg("CROSS-ORIGIN SINK", "c") : "") +
        " " +
        (/^http:/.test(abs) ? bdg("UNENCRYPTED", "c") : "") +
        '<div class="text-xs text-slate-600 mt-2">Method ' +
        (f.method || "get").toUpperCase() +
        " · " +
        p +
        " password · " +
        hid +
        " hidden field(s)</div>"
    );
  });
  const ext = [...doc.querySelectorAll("script[src]")].filter((s) => {
    try {
      return new URL(s.getAttribute("src"), fin).hostname !== fin.hostname;
    } catch (_) {
      return false;
    }
  }).length;
  const ifr = doc.querySelectorAll("iframe").length;
  const mr = !!doc.querySelector("meta[http-equiv=refresh i]");
  const info = bx(
    "Fetched page",
    '<div class="text-sm"><b>' +
      esc((doc.title || "(no title)").slice(0, 120)) +
      '</b></div><div class="font-code-sm text-xs text-slate-600 break-all">' +
      esc(d.url) +
      '</div><div class="text-xs text-slate-600 mt-2">HTTP ' +
      d.status +
      " · " +
      Math.round(d.bytes / 1024) +
      " KB" +
      (d.truncated ? " (truncated at 2 MB)" : "") +
      " · " +
      forms.length +
      " form(s) · " +
      ext +
      " external script(s) · " +
      ifr +
      " iframe(s)" +
      (mr ? " · meta-refresh redirect" : "") +
      "</div>"
  );
  return {
    pw,
    cross,
    html:
      info +
      (fh.join("") || bx("Forms", "No forms found on the page.")) +
      bx("Raw source (first 4 KB)", pre(d.html.slice(0, 4096))),
  };
}

V["credential-detection"] = () =>
  pg(
    "Credential Detection",
    "Inspect live webpage source for credential-harvesting forms and analyze login screenshots with YOLO11n.",
    bx(
      "Target URL",
      '<div class="flex gap-2"><input id="cd-url" class="flex-1 border border-[#E6E0D6] rounded px-3 py-2 font-code-sm text-sm" placeholder="https://example.com/login" value="' +
        esc(hist[0] ? hist[0].url : "") +
        '">' +
        btn("cd-go", "Fetch &amp; Inspect") +
        '</div><div id="cd-st" class="text-xs text-slate-500 mt-2"></div>'
    ) + '<div id="cd-out"></div>'
  );

BIND["credential-detection"] = () => {
  const go2 = async () => {
    const u = $("#cd-url").value.trim();
    if (!u) return;
    const st = $("#cd-st"),
      out = $("#cd-out");
    st.textContent = "Fetching source via SSRF-protected backend…";
    out.innerHTML = "";
    try {
      const d = await fetchSource(/^[a-z]+:\/\//i.test(u) ? u : "http://" + u);
      st.textContent = "";
      out.innerHTML = srcAnalyze(d).html;
    } catch (e) {
      st.innerHTML = '<span class="text-red-700">' + esc(e.message) + "</span>";
    }
  };
  $("#cd-go").onclick = go2;
  $("#cd-url").onkeydown = (e) => e.key == "Enter" && go2();
};
