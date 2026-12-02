# LookAlike – Form and Logo Detection Models

This document describes the two vision components used in LookAlike:
- **Form Detection Model** – identifies and classifies forms on webpage screenshots.
- **Brand Logo Detection Model** – detects brand logos and returns the predicted brand, confidence score, and bounding box.

---

## 1. Form Detection Model

### Overview

The form detection system uses a YOLO-based webpage element detector, spatial grouping, OCR, and pattern-based text analysis to identify form regions and classify them.

### Model and Dataset

| Item | Details |
|---|---|
| Object detection architecture | YOLO11n |
| Dataset | PhishIntention |
| Training epochs | 50 |
| Training images | 8,109 |
| Validation images | 901 |

The detector identifies webpage elements using the following classes:

| Class ID | Class |
|---:|---|
| 0 | Logo |
| 1 | Input |
| 2 | Button |
| 3 | Label |
| 4 | Block |

### Detection and Classification Pipeline

1. **Element detection:** YOLO11n detects webpage elements, including inputs, buttons, and labels.
2. **Spatial grouping:** Related elements are grouped to identify form regions.
3. **OCR:** Tesseract extracts text from detected form regions.
4. **Text analysis:** Predefined text patterns are used to classify each form.

### Form Classifications

| Classification | Description |
|---|---|
| `credential_form` | Form containing authentication-related indicators |
| `potential_credential_form` | Structurally resembles a credential form |
| `contact_form` | Form containing contact-related indicators |
| `non_credential_form` | Search-related form |
| `unclassified_form` | Form that does not match the defined patterns |

### Object Detection Performance

| Metric | Score |
|---|---:|
| Precision | 0.819 |
| Recall | 0.793 |
| mAP@50 | 0.845 |
| mAP@50-95 | 0.563 |

#### Class-wise mAP@50

| Class | Score |
|---|---:|
| Logo | 0.913 |
| Input | 0.891 |
| Button | 0.866 |
| Label | 0.798 |
| Block | 0.757 |

### Limitations

- Form classification relies on OCR and predefined text patterns.
- Classification quality depends on the visibility and quality of text in the webpage screenshot.

---

## 2. Brand Logo Detection Model

### Overview

The brand logo detection component detects logo instances in images and predicts the corresponding brand class. Two detection architectures were evaluated: YOLOv7 and RTMDet-M.

### Architectures

| Model | Backbone | Framework |
|---|---|---|
| YOLOv7 | E-ELAN with auxiliary heads | WongKinYiu/yolov7 |
| RTMDet-M | CSPNeXt with PAFPN | MMDetection |

**Key finding:** RTMDet-M achieved better small-object recall than YOLOv7 in the reported comparison. Its anchor-free design and feature pyramid provide more reliable localisation of small logo patches.

### Dataset

#### LogoDet-3K

- Primary dataset for logo detection.
- 604 logo categories.
- 31,266 annotated images.

Dataset: [LogoDet-3K on Kaggle](https://www.kaggle.com/datasets/lyly99/logodet3k)

#### Custom Dataset

- 1,300 images collected manually from the internet.
- Images labelled in YOLO format (`class_id cx cy w h`, normalised).
- Data augmented per brand category.
- Used for fine-tuning.

### RTMDet-M Configuration

The inference starter uses the repository's **609-class RTMDet-M configuration**.

| Setting | Value |
|---|---|
| Model | RTMDet-M |
| Backbone | CSPNeXt |
| Neck | PAFPN |
| Number of classes | 609 |
| Input size | 640 × 640 |
| Batch size | 48 |
| Maximum training epochs | 300 |
| Base learning rate | 0.004 |
| Pipeline switch epoch | 280 |

The checkpoint is loaded from `weights/RTMDet_best.pth`, with the configuration at `configs/rtmdet/rtmdet_m_609cls.py`.

> **Scope note:** This configuration contains 609 classes. It should not be described as covering every brand or all 3,000 classes in the broader LogoDet-3K dataset.

### Inference

From the `brand-logo-detection` repository root:

```powershell
python logo_detector.py "samples/test.jpg" --threshold 0.35
```

Alternatively, run the test script:

```powershell
python test_logo_detector.py
```

The inference process writes results to `outputs/`:

- `<image>_detections.json` – detected brand, class ID, confidence, and bounding box.
- `<image>_annotated.jpg` – input image annotated with bounding boxes and labels.

### Python Integration

```python
from logo_detector import LogoDetector

detector = LogoDetector(
    device="cuda:0",
    score_threshold=0.35,
)

detections = detector.predict("path/to/image.jpg")
print(detections)
```

Each detection contains the predicted brand, class ID, confidence, and bounding-box coordinates:

```json
{
  "brand": "class_name_from_model_metadata",
  "class_id": 0,
  "confidence": 0.93,
  "bbox": {
    "x1": 120.5,
    "y1": 80.0,
    "x2": 260.0,
    "y2": 190.5
  }
}
```

Bounding-box coordinates are pixel coordinates in `x1, y1, x2, y2` format.

### Environment and Dependencies

The following environment was installed and verified for the inference setup:

- Python 3.10
- NumPy 1.26.4
- PyTorch 2.1.0+cu121
- TorchVision 0.16.0+cu121
- MMEngine 0.10.5
- CUDA available
- NVIDIA GeForce RTX 3050 6GB Laptop GPU

A compatible MMCV build and MMDetection installation are also required. Verify compatibility with the installed PyTorch and CUDA versions before installing. Native Windows support for compiled MMCV operators may be restrictive.

### Limitations

- The model only predicts among the 609 classes in its configuration.
- A detected logo indicates a recognised logo class; it does not, by itself, establish that a webpage is phishing.
- Logo detections should be considered alongside URL/domain checks and other detection signals.

---

## Model Files

| Component | Files |
|---|---|
| Form detection | `best.pt`, `form_detector.py` |
| Logo detection | `logo_detector.py`, `test_logo_detector.py`, `configs/rtmdet/rtmdet_m_609cls.py`, `weights/RTMDet_best.pth` |
