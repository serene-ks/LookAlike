// Navigation, Quick Scan modal, and initial DB hydration
const mainEl = $("main");
const alt = document.createElement("main");
alt.className = "w-full pt-16 bg-[#FAF8F5] min-h-screen";
alt.style.display = "none";
mainEl.after(alt);

const links = $$("a[data-path]");
links.forEach((a) => (a.dataset.o = a.className));
const act = $("a[aria-current=page]").className;
const ina = links.find((a) => a.dataset.path == "overview").dataset.o;

function go(p) {
  cur = p;
  links.forEach((a) => {
    const on = a.dataset.path == p;
    a.className = on ? act : a.dataset.path == "threat-scanner" ? ina : a.dataset.o;
    on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  });
  if (p == "threat-scanner") {
    mainEl.style.display = "";
    alt.style.display = "none";
  } else {
    mainEl.style.display = "none";
    alt.style.display = "";
    alt.innerHTML = V[p]();
    BIND[p] && BIND[p]();
  }
  scrollTo(0, 0);
}
links.forEach((a) => (a.onclick = (e) => { e.preventDefault(); go(a.dataset.path); }));

function quick() {
  let m = $("#qs");
  if (m) m.remove();
  m = document.createElement("div");
  m.id = "qs";
  m.className = "fixed inset-0 z-[100] bg-black/30 flex items-start justify-center pt-32";
  m.innerHTML =
    '<div class="bg-white border border-[#D8D2C7] rounded-xl shadow-2xl p-5 w-[520px] max-w-[92vw]"><div class="font-headline-sm font-bold mb-2">Quick Scan</div><input id="qs-in" class="w-full border border-[#E6E0D6] rounded px-3 py-2 font-code-sm text-sm" placeholder="Paste a URL or domain…"><div class="flex justify-end gap-2 mt-3"><button id="qs-x" class="border border-[#E6E0D6] text-xs px-4 py-2 rounded">Cancel</button><button id="qs-go" class="bg-blue-600 text-white text-xs font-bold px-4 py-2 rounded">Scan</button></div></div>';
  document.body.appendChild(m);
  const i = $("#qs-in");
  i.focus();
  const go1 = () => {
    const v = i.value;
    m.remove();
    runScan(v);
  };
  $("#qs-go").onclick = go1;
  $("#qs-x").onclick = () => m.remove();
  i.onkeydown = (e) => {
    e.key == "Enter" && go1();
    e.key == "Escape" && m.remove();
  };
  m.onclick = (e) => {
    e.target == m && m.remove();
  };
}

$$("button").forEach((b) => {
  const t = b.textContent.trim();
  if (t == "Quick Scan") b.onclick = quick;
  if (t == "Execute Multimodal Scan") b.onclick = () => runScan($("#target-url-input").value);
});

const si = $('input[placeholder^="Search domains"]');
si &&
  si.addEventListener("keydown", (e) => {
    if (e.key == "Enter") {
      runScan(si.value);
    }
  });

// Hydrate initial state from FastAPI + SQLite on page load
(async () => {
  await Promise.all([refreshHistoryFromDb(), refreshPoliciesFromDb(), refreshSettingsFromDb(), refreshCapabilitiesBadge()]);
})();
