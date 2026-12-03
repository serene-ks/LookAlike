from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class BoundingBox(BaseModel):
    x1: int
    y1: int
    x2: int
    y2: int


class BrandDetection(BaseModel):
    brand: str
    confidence: float = Field(ge=0.0, le=1.0)
    bbox: BoundingBox
    detector_source: str = "visual_heuristic"  # rtmdet_m | yolov8_onnx | yolo11n | visual_heuristic


class UIDetection(BaseModel):
    element_type: str  # login_form | password_field | username_field | login_button | input | button | label | block | logo
    confidence: float = Field(ge=0.0, le=1.0)
    bbox: BoundingBox
    detector_source: str = "visual_heuristic"


class VisionAnalysisResult(BaseModel):
    present: bool = False
    vision_backend: str = "visual_heuristic"  # yolo11n_rtmdet | yolo11n_form_detector | yolov8_onnx | visual_heuristic | skipped
    image_width: int | None = None
    image_height: int | None = None
    brand_detections: list[BrandDetection] = Field(default_factory=list)
    ui_detections: list[UIDetection] = Field(default_factory=list)
    detected_primary_brand: str | None = None
    detected_brand_confidence: float = 0.0
    visual_crp_detected: bool = False
    brand_domain_mismatch: bool = False
    brand_domain_mismatch_reason: str | None = None
    detected_forms: list[dict[str, Any]] = Field(default_factory=list)
    form_classification: str | None = None
    layout_score: int | None = None
    annotated_screenshot_id: str | None = None
    annotated_screenshot_path: str | None = None
    latency_ms: float = 0.0
