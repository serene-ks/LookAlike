// Logo detection powered by backend Vision Engine (RTMDet-M 609cls + YOLO11n + Brand Palettes)
const lgImg = (s) =>
  new Promise((ok, no) => {
    const i = new Image();
    i.onload = () => ok(i);
    i.onerror = () => no();
    i.src = s;
  });

async function detectLogo(src, name, refSrc) {
  const targetDomain = (hist[0] && hist[0].url) || "";
  toast("Running backend logo detection…");
  try {
    const data = await apiJson("/api/v1/vision/analyze", {
      method: "POST",
      body: JSON.stringify({
        image_base64: src,
        reference_image_base64: refSrc || null,
        landing_url: targetDomain || null,
      }),
    });

    const dets = data.brand_detections || [];
    const bars = dets.length
      ? dets
          .map(
            (d) =>
              `<div class="mb-2"><div class="flex justify-between text-sm"><b>${esc(d.brand)}</b> <span class="font-code-sm text-xs">${Math.round(
                d.confidence * 100
              )}% (${esc(d.detector_source)})</span></div><div class="h-2 bg-[#EFECE6] rounded"><div class="h-2 rounded" style="width:${Math.round(
                d.confidence * 100
              )}%;background:#7C3AED"></div></div></div>`
          )
          .join("")
      : '<p class="text-sm text-slate-500">No known brand logo detected in this image.</p>';

    const simHtml =
      data.reference_similarity != null
        ? `<div class="mt-3 text-sm">Similarity to reference: <b class="font-code-sm">${(
            data.reference_similarity * 100
          ).toFixed(1)}%</b> ${
            data.reference_similarity >= 0.85
              ? bdg("NEAR-IDENTICAL", "c")
              : data.reference_similarity >= 0.6
              ? bdg("PARTIAL", "w")
              : bdg("DIFFERENT", "s")
          }</div>`
        : "";

    const mismatchHtml = data.brand_domain_mismatch
      ? `<div class="mt-3 text-sm">${bdg("MISMATCH", "c")} ${esc(data.brand_domain_mismatch_reason)}</div>`
      : data.detected_primary_brand && targetDomain
      ? `<div class="mt-3 text-sm">${bdg("CONSISTENT", "s")} Detected brand matches scanned domain.</div>`
      : "";

    const previewSrc = data.annotated_image_url || src;
    modal(
      `Logo detection (${esc(data.vision_backend)}): ${esc(name)}`,
      `<div class="flex flex-col sm:flex-row gap-4">
        <img src="${previewSrc}" class="w-48 h-48 object-contain border border-[#E6E0D6] rounded bg-[#FAF8F5]">
        <div class="flex-1">${bars}${simHtml}${mismatchHtml}</div>
      </div>
      <p class="text-[11px] text-slate-400 mt-3">Backend: ${esc(data.vision_backend)} · Latency: ${data.latency_ms}ms · Form class: ${esc(
        data.form_classification || "none"
      )}</p>`
    );
  } catch (e) {
    toast(e.message || "Vision analysis failed");
  }
}

function logoModal() {
  const m = modal(
    "Logo Detection (Backend Vision)",
    '<label class="text-xs font-bold text-slate-500">SUSPECT SCREENSHOT / LOGO</label><input id="lg-a" type="file" accept="image/*" class="block mb-3 text-sm"><label class="text-xs font-bold text-slate-500">GENUINE REFERENCE (optional)</label><input id="lg-b" type="file" accept="image/*" class="block mb-3 text-sm">' +
      btn("lg-go", "Analyze")
  );
  const rd = (f) =>
    new Promise((ok) => {
      if (!f) return ok(null);
      const r = new FileReader();
      r.onload = () => ok(r.result);
      r.readAsDataURL(f);
    });
  m.querySelector("#lg-go").onclick = async () => {
    const a = m.querySelector("#lg-a").files[0];
    if (!a) return toast("Choose a suspect image first.");
    const [s, r] = await Promise.all([rd(a), rd(m.querySelector("#lg-b").files[0])]);
    m.remove();
    detectLogo(s, a.name, r);
  };
}

const vbr = V["brand-intelligence"];
V["brand-intelligence"] = () =>
  vbr() +
  bx(
    "Logo Detection",
    '<p class="text-sm text-slate-600 mb-3">Upload a suspect screenshot (and optionally a genuine reference logo) to run backend RTMDet-M / YOLO11n + palette brand detection.</p>' +
      btn("lg-open", "Run Logo Detection")
  );
const bbr = BIND["brand-intelligence"];
BIND["brand-intelligence"] = () => {
  bbr();
  $("#lg-open").onclick = logoModal;
};
