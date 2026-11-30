# LookAlike — Phishing Detection System

## About LookAlike

LookAlike is an intelligent phishing detection system designed to identify and analyze potential phishing attempts. It aims to detect suspicious content, recognize indicators of impersonation, and provide evidence-based insights to help distinguish legitimate communication from phishing attempts.

The project follows a modular approach, combining different detection techniques to improve phishing analysis.

This repository contains the **NLP component of LookAlike**, developed to analyze email content and identify potential phishing intent.

---

# NLP Module

## Overview

The NLP module uses a fine-tuned **DistilBERT** model to analyze email text and classify it into two categories:

- `SAFE`
- `PHISHING`

Along with classification, it extracts suspicious phrases and urgency indicators to provide additional context for its predictions.

## Features

- DistilBERT-based phishing email classification.
- Binary classification: SAFE / PHISHING.
- Confidence score generation.
- Automatic GPU acceleration when CUDA is available.
- Local model loading with Hugging Face fallback.
- Automatic model downloading and caching.
- Long email processing using overlapping chunks.
- Rule-based suspicious phrase and urgency detection.
- Structured JSON-compatible output.
- Input validation and error handling.

## Project Structure

```text
LookAlike/
│
├── nlp/
│   ├── intent_classifier.py
│   ├── evidence_detector.py
│   ├── preprocessing.py
│   └── prepare_dataset.py
│
├── notebooks/
│   └── LookAlike_DistilBERT_Training.ipynb
│
├── requirements.txt
└── README.md
```

## Model Information

| Property | Value |
|---|---|
| Architecture | DistilBERT |
| Task | Binary sequence classification |
| Labels | SAFE (0), PHISHING (1) |
| Framework | PyTorch |
| Model library | Hugging Face Transformers |
| Maximum sequence length | 512 tokens |

### Trained Model

The fine-tuned model is hosted on Hugging Face:

**Repository:** https://huggingface.co/wizm0hit/lookalike-distilbert-phishing

The model repository contains:

- `config.json`
- `model.safetensors`
- `tokenizer.json`
- `tokenizer_config.json`

Model weights are hosted separately and are not committed to this Git repository.

### Model Loading

The classifier follows this loading priority:

1. An explicitly provided local model path.
2. The default local model directory: `nlp/models/distilbert_phishing_model/`.
3. The Hugging Face repository if no local model is available.

When downloaded, the model is cached locally. All subsequent inference runs locally using the available CPU or CUDA-enabled GPU.

Email content is not sent to Hugging Face for prediction.

## Dataset and Training

The model was trained using the `zefang-liu/phishing-email-dataset`.

### Dataset Details

| Category | Records |
|---|---:|
| Total cleaned records | 17,533 |
| SAFE | 10,978 |
| PHISHING | 6,555 |

Dataset split:

- Training: 70%
- Validation: 15%
- Testing: 15%
- Random seed: 42

### Training Configuration

| Parameter | Value |
|---|---|
| Base model | DistilBERT |
| Epochs | 3 |
| Maximum sequence length | 512 |
| Batch size | 8 |
| Learning rate | 2e-5 |
| Weight decay | 0.01 |
| Training environment | Google Colab |
| Training GPU | NVIDIA Tesla T4 |

Training notebook:

`notebooks/LookAlike_DistilBERT_Training.ipynb`

### Evaluation Results

The following metrics were obtained on the held-out test dataset:

| Metric | Result |
|---|---:|
| Accuracy | 98.479% |
| Precision | 97.578% |
| Recall | 98.372% |
| F1-score | 97.974% |

These results represent performance on the selected dataset's test split and should not be interpreted as guaranteed real-world phishing detection accuracy.

## Long Email Processing

Since DistilBERT has a maximum input sequence length, longer emails are divided into overlapping chunks.

| Parameter | Value |
|---|---:|
| Chunk size | 384 tokens |
| Overlap | 64 tokens |
| Step size | 320 tokens |
| Aggregation | Maximum phishing probability |

Each chunk is evaluated independently. The highest phishing probability is used to determine the final classification.

For long emails, the resulting confidence is not a calibrated email-level probability.

## Installation

Clone the repository:

```bash
git clone <GITHUB_REPOSITORY_URL>
cd LookAlike
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

The model will automatically download from Hugging Face during initialization if it is not available locally.

## Usage

```python
from nlp.intent_classifier import PhishingIntentClassifier

classifier = PhishingIntentClassifier()

email_text = """
Dear Customer,

Your account requires verification.
Please review your account immediately.
"""

result = classifier.predict(email_text)

print(result)
```

## Output Format

The classifier returns a structured dictionary:

```json
{
  "module": "nlp",
  "status": "success",
  "data": {
    "prediction": "PHISHING",
    "confidence": 0.98
  },
  "evidence": [],
  "warnings": [
    "Prediction is based on email text only.",
    "Confidence is a model probability, not a guarantee.",
    "Evidence phrases are indicators, not proof of phishing."
  ],
  "error": null
}
```

The values above are illustrative.

## NLP Components

### 1. Intent Classifier — `intent_classifier.py`

The primary classification component.

Responsibilities:
- Loads the fine-tuned DistilBERT model.
- Tokenizes email content.
- Predicts SAFE or PHISHING.
- Processes long emails using overlapping chunks.
- Calculates prediction confidence.
- Returns structured results.

### 2. Evidence Detector — `evidence_detector.py`

A rule-based component that identifies suspicious phrases and urgency indicators.

Examples include:
- Account verification requests.
- Password confirmation requests.
- Account suspension messages.
- Urgency-related language.
- Requests to update credentials.

These phrases are supporting indicators, not independent proof of phishing.

### 3. Preprocessing — `preprocessing.py`

Contains text preprocessing utilities used by the NLP pipeline.

### 4. Dataset Preparation — `prepare_dataset.py`

Contains utilities for preparing the dataset used during model development.

## Limitations

- Classification is based on email text only.
- Sender identity and website authenticity are not independently verified by this module.
- Evidence extraction relies on predefined phrase patterns.
- Confidence scores are model probabilities, not guarantees.
- Long-email aggregation can be influenced by a single suspicious chunk.
- Dataset evaluation results may differ from performance on unseen real-world phishing campaigns.