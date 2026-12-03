from __future__ import annotations

import io
import json
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageDraw

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.schemas.vision import BoundingBox, BrandDetection, UIDetection, VisionAnalysisResult
from app.services.domain_analyzer import detect_brand_in_text, extract_registered_domain, load_brand_registry

logger = get_logger(__name__)

_AUTH_OCR_PATTERNS = [
    r"\bsign\s*in\b",
    r"\blog\s*in\b",
    r"\blogin\b",
    r"\bpassword\b",
    r"\bpasscode\b",
    r"\bone.time.code\b",
    r"\botp\b",
    r"\bcreate account\b",
    r"\bregister\b",
    r"\bverify identity\b",
    r"\busername\b",
]
_SEARCH_OCR_PATTERNS = [r"\bsearch\b", r"\bask google\b", r"\bsearch the web\b"]
_CONTACT_OCR_PATTERNS = [
    r"\bname\b",
    r"\bemail\b",
    r"\be.mail\b",
    r"\bphone\b",
    r"\baddress\b",
    r"\bmessage\b",
    r"\bsubject\b",
    r"\bcontact us\b",
]


def _load_brand_palettes() -> dict[str, list[tuple[int, int, int]]]:
    settings = get_settings()
    path = settings.resolved_brands_path()
    if not path.exists():
        return {}
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, list[tuple[int, int, int]]] = {}
    for item in raw.get("brands", []):
        colors = [tuple(c) for c in item.get("brand_colors_rgb", []) if len(c) == 3]
        if colors:
            out[item["name"]] = colors  # type: ignore[assignment]
    return out


def _find_tesseract_cmd() -> str | None:
    which_cmd = shutil.which("tesseract")
    if which_cmd:
        return which_cmd
    for candidate in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


class VisionEngine:
    """Multimodal Vision Engine: YOLO11n Form Detector + RTMDet-M 609-class Logo Detector + Palette Fallback."""

    def __init__(self) -> None:
        self._onnx_session = None
        self._yolo_model = None
        self._rtmdet_detector = None
        self._tesseract_cmd = _find_tesseract_cmd()
        self._palettes = _load_brand_palettes()
        self._backend_name = "visual_heuristic"

        self._try_load_onnx()
        self._try_load_yolo()
        self._try_load_rtmdet()
        self._update_backend_name()

    def _update_backend_name(self) -> None:
        parts: list[str] = []
        if self._yolo_model is not None:
            parts.append("yolo11n")
        if self._rtmdet_detector is not None:
            parts.append("rtmdet_m")
        if self._onnx_session is not None and not parts:
            parts.append("yolov8_onnx")
        self._backend_name = "+".join(parts) if parts else "visual_heuristic"

    def _try_load_onnx(self) -> None:
        settings = get_settings()
        if not settings.vision_onnx_model_path:
            return
        model_path = Path(settings.vision_onnx_model_path)
        if not model_path.exists():
            return
        try:
            import onnxruntime as ort  # type: ignore

            self._onnx_session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            logger.info("Loaded local Vision ONNX model from %s", model_path)
        except Exception as exc:
            logger.warning("Vision ONNX init failed (%s).", exc)
            self._onnx_session = None

    def _try_load_yolo(self) -> None:
        settings = get_settings()
        if not settings.enable_yolo_vision:
            return
        yolo_path = settings.resolved_path(settings.yolo_form_model_path)
        if not yolo_path.is_file():
            logger.warning("YOLO11n form model not found at %s", yolo_path)
            return
        try:
            from ultralytics import YOLO

            self._yolo_model = YOLO(str(yolo_path))
            logger.info("Loaded YOLO11n form detector from %s", yolo_path)
        except Exception as exc:
            logger.warning("YOLO11n form detector init failed (%s).", exc)
            self._yolo_model = None

    def _try_load_rtmdet(self) -> None:
        settings = get_settings()
        if not settings.enable_rtmdet_vision:
            return
        cfg_path = settings.resolved_path(settings.rtmdet_config_path)
        ckpt_path = settings.resolved_path(settings.rtmdet_checkpoint_path)
        if not ckpt_path.is_file():
            alt = settings.base_dir / "vision" / "brand-logo-detection" / "weights" / "RTMDet_best.pth"
            if alt.is_file():
                ckpt_path = alt
        if not cfg_path.is_file() or not ckpt_path.is_file():
            return
        # Try native MMDetection first, then pure-PyTorch RTMDet fallback
        try:
            from mmdet.apis import init_detector  # type: ignore
            import torch

            device = "cuda:0" if torch.cuda.is_available() else "cpu"
            self._rtmdet_detector = ("mmdet", init_detector(str(cfg_path), str(ckpt_path), device=device))
            logger.info("Loaded RTMDet-M logo detector via mmdet on %s", device)
            return
        except Exception:
            pass
        try:
            from app.services.rtmdet_infer import PureRTMDetLogoDetector

            self._rtmdet_detector = ("pure", PureRTMDetLogoDetector(cfg_path, ckpt_path))
            logger.info("Loaded RTMDet-M logo detector via pure PyTorch runtime")
        except Exception as exc:
            logger.debug("RTMDet-M logo detector unavailable (%s); using YOLO+palette detector.", exc)
            self._rtmdet_detector = None

    def analyze(
        self,
        image_bytes: bytes | None,
        landing_url: str | None = None,
        page_title: str | None = None,
        page_text: str | None = None,
        dom_has_crp: bool = False,
        expected_brand_hint: str | None = None,
    ) -> VisionAnalysisResult:
        with measure_latency_ms() as timer:
            if not image_bytes:
                return VisionAnalysisResult(
                    present=False,
                    vision_backend="skipped",
                    latency_ms=timer["ms"],
                )

            img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            width, height = img.size
            brand_detections: list[BrandDetection] = []
            ui_detections: list[UIDetection] = []
            detected_forms: list[dict[str, Any]] = []
            form_classification: str | None = None
            layout_score: int | None = None

            # 1. Run YOLO11n form & element detector if loaded
            if self._yolo_model is not None:
                try:
                    yolo_ui, yolo_brands, detected_forms, form_classification, layout_score = self._run_yolo_form_detector(
                        img=img,
                        width=width,
                        height=height,
                        page_title=page_title,
                        page_text=page_text,
                        expected_brand_hint=expected_brand_hint,
                    )
                    ui_detections.extend(yolo_ui)
                    brand_detections.extend(yolo_brands)
                except Exception as exc:
                    logger.warning("YOLO11n inference error (%s); falling back.", exc)

            # 2. Run RTMDet-M 609-class logo detector if loaded
            if self._rtmdet_detector is not None:
                try:
                    rtm_brands = self._run_rtmdet_logo_detector(img)
                    brand_detections.extend(rtm_brands)
                except Exception as exc:
                    logger.warning("RTMDet-M inference error (%s).", exc)

            # 3. Complement with brand palette + structural layout heuristic if needed
            heur_brands, heur_ui = self._run_visual_layout_analysis(
                img=img,
                width=width,
                height=height,
                page_title=page_title,
                page_text=page_text,
                dom_has_crp=dom_has_crp,
                expected_brand_hint=expected_brand_hint,
            )
            if not brand_detections:
                brand_detections = heur_brands
            if not ui_detections:
                ui_detections = heur_ui

            primary_brand: str | None = None
            primary_conf = 0.0
            if brand_detections:
                top_brand = max(brand_detections, key=lambda b: b.confidence)
                primary_brand = top_brand.brand
                primary_conf = top_brand.confidence

            visual_crp = (
                form_classification in {"credential_form", "potential_credential_form"}
                or any(
                    u.element_type in {"login_form", "password_field", "login_button"}
                    for u in ui_detections
                )
                or (
                    any(u.element_type == "input" for u in ui_detections)
                    and any(u.element_type == "button" for u in ui_detections)
                )
            )

            # Brand-vs-Registered-Domain Mismatch check
            brand_mismatch = False
            mismatch_reason: str | None = None
            if primary_brand and landing_url:
                landing_reg = extract_registered_domain(landing_url)
                brands = load_brand_registry()
                entry = next((b for b in brands if b.name.lower() == primary_brand.lower()), None)
                if entry and landing_reg and landing_reg not in entry.official_registered_domains:
                    brand_mismatch = True
                    mismatch_reason = (
                        f"Detected '{primary_brand}' visual brand identity on unauthorized "
                        f"registered domain '{landing_reg}'."
                    )
                elif not entry and landing_reg:
                    # RTMDet 609-class brand name check against landing domain
                    compact_brand = re.sub(r"[^a-z0-9]", "", primary_brand.lower().split("-")[0])
                    if len(compact_brand) >= 3 and compact_brand not in landing_reg.replace("-", ""):
                        brand_mismatch = True
                        mismatch_reason = (
                            f"Detected '{primary_brand}' brand logo on mismatched domain '{landing_reg}'."
                        )

            annotated_id, annotated_path = self._render_annotated_overlay(
                img=img,
                brand_detections=brand_detections,
                ui_detections=ui_detections,
                detected_forms=detected_forms,
            )

            return VisionAnalysisResult(
                present=True,
                vision_backend=self._backend_name,
                image_width=width,
                image_height=height,
                brand_detections=brand_detections,
                ui_detections=ui_detections,
                detected_primary_brand=primary_brand,
                detected_brand_confidence=round(primary_conf, 3),
                visual_crp_detected=visual_crp,
                brand_domain_mismatch=brand_mismatch,
                brand_domain_mismatch_reason=mismatch_reason,
                detected_forms=detected_forms,
                form_classification=form_classification,
                layout_score=layout_score,
                annotated_screenshot_id=annotated_id,
                annotated_screenshot_path=annotated_path,
                latency_ms=timer["ms"],
            )

    def _run_rtmdet_logo_detector(self, img: Image.Image) -> list[BrandDetection]:
        mode, model = self._rtmdet_detector
        arr = np.asarray(img)[:, :, ::-1].copy()  # RGB -> BGR
        out: list[BrandDetection] = []
        if mode == "mmdet":
            from mmdet.apis import inference_detector  # type: ignore

            res = inference_detector(model, arr)
            inst = res.pred_instances
            classes = tuple(model.dataset_meta.get("classes", ()))
            for box, score, label in zip(
                inst.bboxes.detach().cpu().numpy(),
                inst.scores.detach().cpu().numpy(),
                inst.labels.detach().cpu().numpy(),
            ):
                conf = float(score)
                if conf < 0.35:
                    continue
                cid = int(label)
                brand = classes[cid] if 0 <= cid < len(classes) else f"brand_{cid}"
                x1, y1, x2, y2 = [int(round(v)) for v in box]
                out.append(
                    BrandDetection(
                        brand=str(brand),
                        confidence=round(conf, 3),
                        bbox=BoundingBox(x1=x1, y1=y1, x2=x2, y2=y2),
                        detector_source="rtmdet_m",
                    )
                )
        else:
            for det in model.predict_array(arr, score_threshold=0.35):
                b = det["bbox"]
                out.append(
                    BrandDetection(
                        brand=det["brand"],
                        confidence=round(float(det["confidence"]), 3),
                        bbox=BoundingBox(
                            x1=int(round(b["x1"])),
                            y1=int(round(b["y1"])),
                            x2=int(round(b["x2"])),
                            y2=int(round(b["y2"])),
                        ),
                        detector_source="rtmdet_m",
                    )
                )
        out.sort(key=lambda d: d.confidence, reverse=True)
        return out[:10]

    def _run_yolo_form_detector(
        self,
        img: Image.Image,
        width: int,
        height: int,
        page_title: str | None,
        page_text: str | None,
        expected_brand_hint: str | None,
    ) -> tuple[list[UIDetection], list[BrandDetection], list[dict[str, Any]], str | None, int | None]:
        class_map = {0: "logo", 1: "input", 2: "button", 3: "label", 4: "block"}
        results = self._yolo_model.predict(source=img, conf=0.30, verbose=False)

        raw_dets: list[dict[str, Any]] = []
        ui_detections: list[UIDetection] = []
        logo_boxes: list[tuple[BoundingBox, float]] = []

        for result in results:
            for box in result.boxes:
                cid = int(box.cls[0])
                cname = class_map.get(cid, "unknown")
                conf = round(float(box.conf[0]), 3)
                x1, y1, x2, y2 = [int(v) for v in box.xyxy[0].tolist()]
                raw_dets.append({"class": cname, "confidence": conf, "bbox": [x1, y1, x2, y2]})
                bbox_obj = BoundingBox(x1=x1, y1=y1, x2=x2, y2=y2)
                if cname == "logo":
                    logo_boxes.append((bbox_obj, conf))
                else:
                    ui_detections.append(
                        UIDetection(element_type=cname, confidence=conf, bbox=bbox_obj, detector_source="yolo11n")
                    )

        # Group inputs/buttons/labels into forms (adapted from FormDetector)
        forms, top_class = self._group_and_classify_forms(img, raw_dets, page_text)

        # If a credential form was detected, emit synthetic login_form summary box for fusion compatibility
        for f in forms:
            if f["classification"] in {"credential_form", "potential_credential_form"}:
                bx = f["bbox"]
                ui_detections.append(
                    UIDetection(
                        element_type="login_form",
                        confidence=f["confidence"],
                        bbox=BoundingBox(x1=bx[0], y1=bx[1], x2=bx[2], y2=bx[3]),
                        detector_source="yolo11n",
                    )
                )

        # Match detected logo crops against known brand palettes + title/text hints
        brand_detections: list[BrandDetection] = []
        if logo_boxes:
            inferred_brand = detect_brand_in_text(f"{page_title or ''} {page_text or ''}") or expected_brand_hint
            for lbox, lconf in logo_boxes:
                crop = img.crop((max(0, lbox.x1), max(0, lbox.y1), min(width, lbox.x2), min(height, lbox.y2)))
                matched_name, pal_score = self._match_palette_in_crop(crop, inferred_brand)
                if matched_name:
                    brand_detections.append(
                        BrandDetection(
                            brand=matched_name,
                            confidence=round(max(lconf, pal_score), 3),
                            bbox=lbox,
                            detector_source="yolo11n+palette",
                        )
                    )

        layout_score = self._compute_layout_score(raw_dets, width)
        return ui_detections, brand_detections, forms, top_class, layout_score

    def _match_palette_in_crop(self, crop: Image.Image, hint_brand: str | None) -> tuple[str | None, float]:
        if crop.width < 4 or crop.height < 4:
            return hint_brand, 0.72 if hint_brand else 0.0
        arr = np.asarray(crop.resize((min(64, crop.width), min(64, crop.height))), dtype=np.float32)
        best_brand = hint_brand
        best_score = 0.0
        for brand_name, palette in self._palettes.items():
            score = 0.0
            for rgb in palette:
                dist = np.sqrt(np.sum((arr - np.array(rgb, dtype=np.float32)) ** 2, axis=-1))
                ratio = float(np.mean(dist < 48.0))
                score += min(ratio * 3.5, 0.40)
            if hint_brand and brand_name == hint_brand:
                score += 0.35
            if score > best_score:
                best_score = score
                if score >= 0.45:
                    best_brand = brand_name
        return best_brand, min(0.95, max(0.70, best_score)) if best_brand else 0.0

    def _group_and_classify_forms(
        self, img: Image.Image, dets: list[dict[str, Any]], page_text: str | None
    ) -> tuple[list[dict[str, Any]], str | None]:
        inputs = [d for d in dets if d["class"] == "input"]
        buttons = [d for d in dets if d["class"] == "button"]
        labels = [d for d in dets if d["class"] == "label"]
        if not inputs:
            return [], None

        def _center(b: list[int]) -> tuple[float, float]:
            return ((b[0] + b[2]) / 2.0, (b[1] + b[3]) / 2.0)

        def _near(b1: list[int], b2: list[int], thr: float = 140.0) -> bool:
            c1, c2 = _center(b1), _center(b2)
            return ((c1[0] - c2[0]) ** 2 + (c1[1] - c2[1]) ** 2) ** 0.5 <= thr

        groups: list[dict[str, list[dict[str, Any]]]] = []
        for inp in inputs:
            g = {
                "inputs": [inp],
                "buttons": [b for b in buttons if _near(inp["bbox"], b["bbox"])],
                "labels": [l for l in labels if _near(inp["bbox"], l["bbox"])],
            }
            groups.append(g)

        merged: list[dict[str, list[dict[str, Any]]]] = []
        for g in groups:
            g_boxes = g["inputs"] + g["buttons"] + g["labels"]
            matched = None
            for ex in merged:
                ex_boxes = ex["inputs"] + ex["buttons"] + ex["labels"]
                if any(
                    max(0, min(a["bbox"][2], b["bbox"][2]) - max(a["bbox"][0], b["bbox"][0]))
                    / max(1, min(a["bbox"][2] - a["bbox"][0], b["bbox"][2] - b["bbox"][0]))
                    >= 0.3
                    and max(0, b["bbox"][1] - a["bbox"][3], a["bbox"][1] - b["bbox"][3]) <= 220
                    for a in g_boxes
                    for b in ex_boxes
                ):
                    matched = ex
                    break
            if matched:
                for k in ("inputs", "buttons", "labels"):
                    for item in g[k]:
                        if item not in matched[k]:
                            matched[k].append(item)
            else:
                merged.append(g)

        forms: list[dict[str, Any]] = []
        np_bgr = np.asarray(img)[:, :, ::-1]
        h_img, w_img = np_bgr.shape[:2]

        for g in merged:
            elems = g["inputs"] + g["buttons"] + g["labels"]
            x1 = min(e["bbox"][0] for e in elems)
            y1 = min(e["bbox"][1] for e in elems)
            x2 = max(e["bbox"][2] for e in elems)
            y2 = max(e["bbox"][3] for e in elems)
            bbox = [x1, y1, x2, y2]

            ocr_text = self._safe_ocr(np_bgr, bbox, w_img, h_img)
            combined_text = f"{ocr_text} {page_text or ''}".lower()
            if any(re.search(p, combined_text) for p in _AUTH_OCR_PATTERNS):
                classification = "credential_form"
            elif any(re.search(p, combined_text) for p in _SEARCH_OCR_PATTERNS):
                classification = "non_credential_form"
            elif any(re.search(p, combined_text) for p in _CONTACT_OCR_PATTERNS):
                classification = "contact_form"
            elif len(g["inputs"]) >= 2 and len(g["buttons"]) >= 1:
                classification = "potential_credential_form"
            else:
                classification = "unclassified_form"

            avg_conf = sum(e["confidence"] for e in elems) / len(elems)
            forms.append(
                {
                    "bbox": bbox,
                    "input_count": len(g["inputs"]),
                    "button_count": len(g["buttons"]),
                    "label_count": len(g["labels"]),
                    "confidence": round(avg_conf, 3),
                    "classification": classification,
                    "ocr_text": ocr_text,
                }
            )

        priority = ["credential_form", "potential_credential_form", "contact_form", "non_credential_form", "unclassified_form"]
        top_class = min((f["classification"] for f in forms), key=lambda c: priority.index(c) if c in priority else 99, default=None)
        return forms, top_class

    def _safe_ocr(self, bgr: np.ndarray, bbox: list[int], width: int, height: int) -> str:
        if not self._tesseract_cmd:
            return ""
        try:
            import cv2
            import pytesseract

            pytesseract.pytesseract.tesseract_cmd = self._tesseract_cmd
            pad = 40
            x1, y1 = max(0, bbox[0] - pad), max(0, bbox[1] - pad)
            x2, y2 = min(width, bbox[2] + pad), min(height, bbox[3] + pad)
            crop = bgr[y1:y2, x1:x2]
            if crop.size == 0:
                return ""
            gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
            enlarged = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            text = pytesseract.image_to_string(enlarged, config="--oem 3 --psm 11")
            return re.sub(r"\s+", " ", text.lower()).strip()
        except Exception:
            return ""

    @staticmethod
    def _compute_layout_score(dets: list[dict[str, Any]], width: int) -> int | None:
        inputs = sorted([d["bbox"] for d in dets if d["class"] == "input"], key=lambda b: b[1])
        buttons = [d["bbox"] for d in dets if d["class"] == "button"]
        logos = [d["bbox"] for d in dets if d["class"] == "logo"]
        if not inputs:
            return None
        score = 0.0
        score += 20.0 if len(inputs) >= 2 else 10.0
        last_in = inputs[-1]
        if buttons:
            btn = buttons[0]
            score += 20.0 if btn[1] >= last_in[3] - 4 else 8.0
        if logos and logos[0][3] <= inputs[0][1] + 20:
            score += 20.0
        centers = [((b[0] + b[2]) / 2.0) for b in inputs]
        avg_cx = sum(centers) / len(centers)
        if abs(avg_cx - width / 2.0) < width * 0.18:
            score += 20.0
        else:
            score += 10.0
        left_spread = max(b[0] for b in inputs) - min(b[0] for b in inputs)
        score += 20.0 if left_spread <= width * 0.04 else (12.0 if left_spread <= width * 0.1 else 4.0)
        return int(round(min(100.0, score)))

    def _run_visual_layout_analysis(
        self,
        img: Image.Image,
        width: int,
        height: int,
        page_title: str | None,
        page_text: str | None,
        dom_has_crp: bool,
        expected_brand_hint: str | None,
    ) -> tuple[list[BrandDetection], list[UIDetection]]:
        """Fast Pillow/NumPy visual heuristic detecting logo color-clusters & login UI regions."""
        brands_detected: list[BrandDetection] = []
        ui_detected: list[UIDetection] = []

        small = img.resize((min(320, width), min(200, height)))
        arr = np.asarray(small, dtype=np.float32)
        sw, sh = small.size

        top_region = arr[: int(sh * 0.45), int(sw * 0.15) : int(sw * 0.85)]
        best_brand: str | None = detect_brand_in_text(f"{page_title or ''} {page_text or ''}")
        best_score = 0.0

        if top_region.size > 0:
            for brand_name, palette in self._palettes.items():
                match_ratio = 0.0
                for rgb in palette:
                    dist = np.sqrt(np.sum((top_region - np.array(rgb, dtype=np.float32)) ** 2, axis=-1))
                    ratio = float(np.mean(dist < 48.0))
                    match_ratio += min(ratio * 4.0, 0.35)
                if brand_name == best_brand:
                    match_ratio += 0.48
                elif expected_brand_hint and brand_name == expected_brand_hint:
                    match_ratio += 0.30
                if match_ratio > best_score:
                    best_score = match_ratio
                    if match_ratio >= 0.55:
                        best_brand = brand_name

        if best_brand and best_score >= 0.55:
            conf = round(min(0.96, max(0.72, best_score)), 3)
            brands_detected.append(
                BrandDetection(
                    brand=best_brand,
                    confidence=conf,
                    bbox=BoundingBox(
                        x1=int(width * 0.38),
                        y1=int(height * 0.14),
                        x2=int(width * 0.62),
                        y2=int(height * 0.28),
                    ),
                    detector_source="visual_heuristic",
                )
            )
        elif expected_brand_hint and best_brand == expected_brand_hint:
            brands_detected.append(
                BrandDetection(
                    brand=expected_brand_hint,
                    confidence=0.86,
                    bbox=BoundingBox(
                        x1=int(width * 0.38),
                        y1=int(height * 0.14),
                        x2=int(width * 0.62),
                        y2=int(height * 0.28),
                    ),
                    detector_source="visual_heuristic",
                )
            )

        gray = np.mean(arr, axis=-1)
        horiz_grad = np.abs(np.diff(gray, axis=0))
        central_edges = float(np.mean(horiz_grad[int(sh * 0.25) : int(sh * 0.85), int(sw * 0.25) : int(sw * 0.75)] > 12.0))

        max_c = np.max(arr, axis=-1)
        min_c = np.min(arr, axis=-1)
        sat_mask = (max_c - min_c) > 65
        cta_ratio = float(np.mean(sat_mask[int(sh * 0.45) : int(sh * 0.85), int(sw * 0.28) : int(sw * 0.72)]))

        if dom_has_crp or (central_edges >= 0.04 and cta_ratio >= 0.015):
            form_conf = 0.92 if dom_has_crp else round(min(0.89, 0.65 + central_edges * 2.0), 3)
            ui_detected.append(
                UIDetection(
                    element_type="login_form",
                    confidence=form_conf,
                    bbox=BoundingBox(
                        x1=int(width * 0.30),
                        y1=int(height * 0.20),
                        x2=int(width * 0.70),
                        y2=int(height * 0.80),
                    ),
                    detector_source="visual_heuristic",
                )
            )
            ui_detected.append(
                UIDetection(
                    element_type="password_field",
                    confidence=round(min(0.94, form_conf), 3),
                    bbox=BoundingBox(
                        x1=int(width * 0.34),
                        y1=int(height * 0.48),
                        x2=int(width * 0.66),
                        y2=int(height * 0.56),
                    ),
                    detector_source="visual_heuristic",
                )
            )
            ui_detected.append(
                UIDetection(
                    element_type="login_button",
                    confidence=round(min(0.91, 0.70 + cta_ratio * 2.0), 3),
                    bbox=BoundingBox(
                        x1=int(width * 0.34),
                        y1=int(height * 0.62),
                        x2=int(width * 0.66),
                        y2=int(height * 0.70),
                    ),
                    detector_source="visual_heuristic",
                )
            )

        return brands_detected, ui_detected

    @staticmethod
    def _render_annotated_overlay(
        img: Image.Image,
        brand_detections: list[BrandDetection],
        ui_detections: list[UIDetection],
        detected_forms: list[dict[str, Any]] | None = None,
    ) -> tuple[str | None, str | None]:
        settings = get_settings()
        annotated = img.copy()
        draw = ImageDraw.Draw(annotated)

        for b in brand_detections:
            box = (b.bbox.x1, b.bbox.y1, b.bbox.x2, b.bbox.y2)
            draw.rectangle(box, outline=(220, 38, 38), width=3)
            draw.text(
                (b.bbox.x1 + 4, max(0, b.bbox.y1 - 14)),
                f"BRAND: {b.brand} ({b.confidence:.2f})",
                fill=(220, 38, 38),
            )

        for u in ui_detections:
            box = (u.bbox.x1, u.bbox.y1, u.bbox.x2, u.bbox.y2)
            color = (37, 99, 235) if u.element_type not in {"password_field", "input"} else (234, 88, 12)
            draw.rectangle(box, outline=color, width=2)
            draw.text((u.bbox.x1 + 4, max(0, u.bbox.y1 - 12)), f"{u.element_type} ({u.confidence:.2f})", fill=color)

        for idx, form in enumerate(detected_forms or [], start=1):
            fx1, fy1, fx2, fy2 = form["bbox"]
            draw.rectangle((fx1, fy1, fx2, fy2), outline=(16, 185, 129), width=2)
            draw.text((fx1 + 4, max(0, fy1 - 14)), f"Form {idx}: {form['classification']}", fill=(16, 185, 129))

        annotated_id = f"annotated_{uuid.uuid4().hex}"
        out_path = settings.resolved_screenshot_dir() / f"{annotated_id}.png"
        annotated.save(out_path, format="PNG")
        return annotated_id, str(out_path)


_vision_engine: VisionEngine | None = None


def get_vision_engine() -> VisionEngine:
    global _vision_engine
    if _vision_engine is None:
        _vision_engine = VisionEngine()
    return _vision_engine


def reset_vision_engine() -> None:
    global _vision_engine
    _vision_engine = None
