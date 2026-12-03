// Login-screenshot layout & YOLO11n form detector analysis (backend + client alignment checks)
async function analyzeLayout(src, name) {
  toast("Analyzing login screenshot layout with YOLO11n…");
  try {
    const data = await apiJson("/api/v1/vision/analyze", {
      method: "POST",
      body: JSON.stringify({
        image_base64: src,
        landing_url: (hist[0] && hist[0].url) || null,
      }),
    });
    const forms = data.detected_forms || [];
    const ui = data.ui_detections || [];
    const score = data.layout_score != null ? data.layout_score : data.visual_crp_detected ? 78 : 40;
    const verdict =
      data.form_classification === "credential_form" || data.visual_crp_detected
        ? ["CREDENTIAL FORM DETECTED", "c"]
        : forms.length
        ? [String(data.form_classification || "FORM DETECTED").toUpperCase(), "w"]
        : ["NO FORM FOUND", "s"];

    const details = forms.length
      ? forms
          .map(
            (f, idx) =>
              `<div class="text-sm py-1.5 border-t border-[#E6E0D6]">
                <b>Form ${idx + 1}:</b> ${bdg(f.classification, f.classification.includes("credential") ? "c" : "w")}
                <span class="font-code-sm text-xs text-slate-600 ml-2">inputs=${f.input_count} · buttons=${f.button_count} · labels=${f.label_count} · conf=${f.confidence}</span>
              </div>`
          )
          .join("")
      : `<div class="text-sm text-slate-600 py-2">Detected ${ui.length} UI element(s) via ${esc(data.vision_backend)}.</div>`;

    const imgUrl = data.annotated_image_url || src;
    const m = modal(
      `Login layout & YOLO11n analysis: ${esc(name)}`,
      `<div class="flex items-center gap-3 mb-3">
        <b class="font-headline-lg text-4xl">${score}<span class="text-base text-slate-500">/100</span></b>
        ${bdg(verdict[0], verdict[1])}
        <span class="font-code-sm text-xs text-slate-500">${esc(data.vision_backend)} · ${data.latency_ms}ms</span>
      </div>
      <img src="${imgUrl}" class="max-h-72 mx-auto border border-[#E6E0D6] rounded mb-3">
      ${details}
      <div class="mt-3">${btn("lay-logo", "Run brand logo check on this image", "border border-[#E6E0D6] text-slate-700")}</div>`
    );
    m.querySelector("#lay-logo").onclick = () => {
      m.remove();
      detectLogo(src, name);
    };
  } catch (e) {
    toast(e.message || "Layout analysis failed");
  }
}

function pickLayout() {
  const f = document.createElement("input");
  f.type = "file";
  f.accept = "image/*";
  f.onchange = () => {
    const file = f.files[0];
    if (!file) return;
    const r = new FileReader();
    r.onload = () => analyzeLayout(r.result, file.name);
    r.readAsDataURL(file);
  };
  f.click();
}

const vcd = V["credential-detection"];
V["credential-detection"] = () =>
  vcd() +
  bx(
    "Login Screenshot Layout & Form Detection (YOLO11n)",
    '<p class="text-sm text-slate-600 mb-3">Upload a webpage screenshot. The backend YOLO11n form detector locates inputs, buttons, labels, and logos, groups forms, and classifies credential harvesting layouts.</p>' +
      btn("lay-open", "Upload Login Screenshot")
  );
const bcd = BIND["credential-detection"];
BIND["credential-detection"] = () => {
  bcd();
  $("#lay-open").onclick = pickLayout;
};
