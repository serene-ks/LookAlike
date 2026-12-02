from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageFont


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG = PROJECT_ROOT / "configs" / "rtmdet" / "rtmdet_m_609cls.py"
DEFAULT_CHECKPOINT = PROJECT_ROOT / "weights" / "RTMDet_best.pth"
HF_REPO_ID = os.getenv("LOOKALIKE_HF_REPO_ID", "wizm0hit/lookalike-vision-models")
HF_CHECKPOINT_FILENAME = os.getenv("LOOKALIKE_RTMDET_FILENAME", "RTMDet_best.pth")


class LogoDetector:
    """Inference wrapper for the repository's RTMDet-M logo detector."""

    def __init__(
        self,
        config_path: str | Path = DEFAULT_CONFIG,
        checkpoint_path: str | Path | None = None,
        device: str = "cuda:0",
        score_threshold: float = 0.35,
    ) -> None:
        try:
            import torch
            from mmdet.apis import init_detector
        except ImportError as exc:
            raise RuntimeError(
                "MMDetection dependencies are not installed. Install the "
                "compatible MMEngine/MMCV/MMDetection stack first."
            ) from exc

        self.config_path = Path(config_path).resolve()
        self.score_threshold = float(score_threshold)

        if not self.config_path.is_file():
            raise FileNotFoundError(f"Config not found: {self.config_path}")

        # Prefer a local checkpoint when present; otherwise fetch it from Hugging Face.
        if checkpoint_path is not None:
            resolved_checkpoint = Path(checkpoint_path).expanduser().resolve()
            if not resolved_checkpoint.is_file():
                raise FileNotFoundError(f"Checkpoint not found: {resolved_checkpoint}")
            self.checkpoint_path = resolved_checkpoint
        elif DEFAULT_CHECKPOINT.is_file():
            self.checkpoint_path = DEFAULT_CHECKPOINT.resolve()
        else:
            try:
                from huggingface_hub import hf_hub_download
            except ImportError as exc:
                raise RuntimeError(
                    "The RTMDet checkpoint is not available locally and "
                    "huggingface_hub is not installed. Install it with "
                    "`pip install huggingface_hub`."
                ) from exc

            try:
                self.checkpoint_path = Path(
                    hf_hub_download(
                        repo_id=HF_REPO_ID,
                        filename=HF_CHECKPOINT_FILENAME,
                    )
                )
            except Exception as exc:
                raise RuntimeError(
                    f"Could not download {HF_CHECKPOINT_FILENAME!r} from "
                    f"Hugging Face repo {HF_REPO_ID!r}. Check that the repo "
                    "is public, the filename is correct, and you have "
                    "internet access."
                ) from exc

        if device.startswith("cuda") and not torch.cuda.is_available():
            raise RuntimeError(
                "CUDA was requested but PyTorch cannot access a CUDA GPU. "
                "Use device='cpu' or fix the PyTorch CUDA installation."
            )

        self.device = device
        self.model = init_detector(
            str(self.config_path),
            str(self.checkpoint_path),
            device=self.device,
        )
        self.classes = tuple(self.model.dataset_meta.get("classes", ()))

    def predict(self, image_path: str | Path) -> list[dict[str, Any]]:
        """Return detections as class, confidence, and xyxy pixel coordinates."""
        from mmdet.apis import inference_detector

        image_path = Path(image_path).resolve()
        if not image_path.is_file():
            raise FileNotFoundError(f"Image not found: {image_path}")

        result = inference_detector(self.model, str(image_path))
        instances = result.pred_instances

        boxes = instances.bboxes.detach().cpu().numpy()
        scores = instances.scores.detach().cpu().numpy()
        labels = instances.labels.detach().cpu().numpy()

        detections: list[dict[str, Any]] = []
        for box, score, label in zip(boxes, scores, labels):
            confidence = float(score)
            if confidence < self.score_threshold:
                continue

            class_id = int(label)
            class_name = (
                self.classes[class_id]
                if 0 <= class_id < len(self.classes)
                else f"class_{class_id}"
            )

            x1, y1, x2, y2 = [float(value) for value in box]
            detections.append(
                {
                    "brand": str(class_name),
                    "class_id": class_id,
                    "confidence": round(confidence, 6),
                    "bbox": {
                        "x1": round(x1, 2),
                        "y1": round(y1, 2),
                        "x2": round(x2, 2),
                        "y2": round(y2, 2),
                    },
                }
            )

        detections.sort(key=lambda item: item["confidence"], reverse=True)
        return detections

    def predict_and_save(
        self,
        image_path: str | Path,
        output_dir: str | Path = "outputs",
    ) -> dict[str, Any]:
        """Run inference, save JSON and an annotated image, and return the JSON data."""
        image_path = Path(image_path).resolve()
        output_dir = Path(output_dir).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)

        detections = self.predict(image_path)
        payload = {
            "image": str(image_path),
            "model": "RTMDet-M",
            "score_threshold": self.score_threshold,
            "detection_count": len(detections),
            "detections": detections,
        }

        json_path = output_dir / f"{image_path.stem}_detections.json"
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        annotated_path = output_dir / f"{image_path.stem}_annotated.jpg"
        self._draw_detections(image_path, detections, annotated_path)

        payload["json_output"] = str(json_path)
        payload["annotated_image"] = str(annotated_path)
        return payload

    @staticmethod
    def _draw_detections(
        image_path: Path,
        detections: list[dict[str, Any]],
        output_path: Path,
    ) -> None:
        image = Image.open(image_path).convert("RGB")
        draw = ImageDraw.Draw(image)
        try:
            font = ImageFont.truetype("arial.ttf", 16)
        except OSError:
            font = ImageFont.load_default()

        for detection in detections:
            box = detection["bbox"]
            coords = (box["x1"], box["y1"], box["x2"], box["y2"])
            label = f'{detection["brand"]} {detection["confidence"]:.2f}'
            draw.rectangle(coords, outline=(255, 60, 60), width=3)
            text_box = draw.textbbox((coords[0], max(0, coords[1] - 20)), label, font=font)
            draw.rectangle(text_box, fill=(255, 60, 60))
            draw.text(
                (coords[0], max(0, coords[1] - 20)),
                label,
                fill=(255, 255, 255),
                font=font,
            )

        image.save(output_path, quality=95)


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect brand logos in an image.")
    parser.add_argument("image", help="Path to the input image")
    parser.add_argument("--threshold", type=float, default=0.35)
    parser.add_argument("--device", default="cuda:0", help="cuda:0 or cpu")
    parser.add_argument("--output-dir", default="outputs")
    args = parser.parse_args()

    detector = LogoDetector(
        device=args.device,
        score_threshold=args.threshold,
    )
    result = detector.predict_and_save(args.image, args.output_dir)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
