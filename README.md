# LookAlike – Vision Models

## Overview

The Vision module of LookAlike is designed to analyze webpage screenshots and identify important visual elements related to phishing detection.

It currently uses a YOLO-based object detection model and a form detection system with OCR.

## 1. Webpage Element Detection Model

**Architecture:** YOLO11n

**Dataset:** PhishIntention

The model detects five webpage element classes:

| Class ID | Class |
|---|---|
| 0 | Logo |
| 1 | Input |
| 2 | Button |
| 3 | Label |
| 4 | Block |

### Training Details

- Model: YOLO11n
- Training epochs: 50
- Dataset training images: 8,109
- Dataset validation images: 901

### Model Performance

| Metric | Score |
|---|---:|
| Precision | 0.819 |
| Recall | 0.793 |
| mAP@50 | 0.845 |
| mAP@50-95 | 0.563 |

### Class-wise mAP@50

| Class | Score |
|---|---:|
| Logo | 0.913 |
| Input | 0.891 |
| Button | 0.866 |
| Label | 0.798 |
| Block | 0.757 |

## 2. Form Detection Model

The form detection system uses the trained YOLO model to identify webpage elements and group related elements into form regions.

It uses:
- YOLO detections for inputs, buttons and labels.
- Spatial grouping to identify related webpage elements.
- Tesseract OCR to extract text from detected form regions.
- Pattern-based text analysis to classify forms.

### Form Classifications

| Classification | Description |
|---|---|
| `credential_form` | Form containing authentication-related indicators |
| `potential_credential_form` | Structurally resembles a credential form |
| `contact_form` | Form containing contact-related indicators |
| `non_credential_form` | Search-related form |
| `unclassified_form` | Form that does not match the defined patterns |

## 3. Model Limitations

- The YOLO model detects generic webpage elements; it does not identify the brand represented by a logo.
- Form classification uses OCR and predefined text patterns.
- Classification depends on the visibility and quality of webpage text.

## Model Files

- `best.pt` – Trained YOLO model weights.
- `form_detector.py` – Form grouping, OCR and classification implementation.
- `logo_detector.py` – Logo detection implementation.