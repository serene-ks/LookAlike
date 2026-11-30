
import torch
from pathlib import Path
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification
)

from .evidence_detector import EmailEvidenceDetector


class PhishingIntentClassifier:

    
    def __init__(self, model_path=None):

        self.device = torch.device(
            "cuda" if torch.cuda.is_available() else "cpu"
        )

        default_local_path = (
            Path(__file__).resolve().parent
            / "models"
            / "distilbert_phishing_model"
        )

        self.huggingface_model_id = (
            "wizm0hit/lookalike-distilbert-phishing"
        )

        # Prefer an explicitly supplied local model.
        if model_path is not None:
            self.model_path = Path(model_path)

            if not self.model_path.exists():
                raise FileNotFoundError(
                    f"Model directory not found: {self.model_path}"
                )

            model_source = str(self.model_path)

        # Otherwise, use the existing local model if available.
        elif default_local_path.exists():
            self.model_path = default_local_path
            model_source = str(self.model_path)

        # Download from Hugging Face if no local model exists.
        else:
            self.model_path = None
            model_source = self.huggingface_model_id

            print("Local model not found. Loading from Hugging Face...")

        self.tokenizer = AutoTokenizer.from_pretrained(
            model_source
        )

        self.model = AutoModelForSequenceClassification.from_pretrained(
            model_source
        )

        self.model.to(self.device)
        self.model.eval()

        self.labels = {
            0: "SAFE",
            1: "PHISHING"
        }

        # Initialize evidence detector
        self.evidence_detector = EmailEvidenceDetector()

        print(f"NLP Classifier loaded on: {self.device}")
        print(f"Model source: {model_source}")


    
    def _predict_chunks(self, email_text):
        CHUNK_SIZE = 384
        OVERLAP = 64
        STEP = CHUNK_SIZE - OVERLAP

        tokens = self.tokenizer(
            email_text,
            add_special_tokens=False,
            truncation=False
        )["input_ids"]

        chunks = []
        start_positions = []
        end_positions = []

        for start in range(0, len(tokens), STEP):
            chunk = tokens[start:start + CHUNK_SIZE]

            if not chunk:
                break

            chunks.append(chunk)
            start_positions.append(start)
            end_positions.append(start + len(chunk))

            if start + CHUNK_SIZE >= len(tokens):
                break

        chunk_results = []

        for index, chunk in enumerate(chunks):
            chunk_text = self.tokenizer.decode(
                chunk,
                skip_special_tokens=True,
                clean_up_tokenization_spaces=False
            )

            inputs = self.tokenizer(
                chunk_text,
                truncation=True,
                max_length=512,
                return_tensors="pt"
            )

            inputs = {
                key: value.to(self.device)
                for key, value in inputs.items()
            }

            with torch.inference_mode():
                outputs = self.model(**inputs)
                probabilities = torch.softmax(
                    outputs.logits,
                    dim=-1
                )[0]

            chunk_text_lower = chunk_text.lower()

            chunk_results.append({
                "chunk": index + 1,
                "start_token": start_positions[index],
                "end_token": end_positions[index],
                "contains_verify_account": (
                    "verify your account" in chunk_text_lower
                ),
                "contains_suspended": (
                    "account has been suspended" in chunk_text_lower
                ),
                "safe_probability": round(
                    probabilities[0].item(), 4
                ),
                "phishing_probability": round(
                    probabilities[1].item(), 4
                )
            })

        max_phishing = max(
            item["phishing_probability"]
            for item in chunk_results
        )

        predicted_class = 1 if max_phishing >= 0.5 else 0

        confidence = (
            max_phishing if predicted_class == 1
            else 1 - max_phishing
        )

        return {
            "prediction": self.labels[predicted_class],
            "confidence": round(confidence, 4),
            "chunk_count": len(chunks),
            "aggregation": "maximum_phishing_probability",
            "chunk_results": chunk_results
        }

    def predict(self, email_text):

        if not isinstance(email_text, str) or not email_text.strip():
            return {
                "module": "nlp",
                "status": "error",
                "data": None,
                "evidence": [],
                "warnings": [],
                "error": "Email text is empty or invalid."
            }

        try:
            token_count = len(
                self.tokenizer(
                    email_text,
                    add_special_tokens=False
                )["input_ids"]
            )

            if token_count > 510:
                prediction_data = self._predict_chunks(email_text)

                warnings = [
                    "Long email processed using overlapping chunks.",
                    "Maximum chunk phishing probability is not calibrated email-level confidence.",
                    "Prediction is based on email text only."
                ]

            else:
                inputs = self.tokenizer(
                    email_text,
                    truncation=True,
                    max_length=512,
                    padding=True,
                    return_tensors="pt"
                )

                inputs = {
                    key: value.to(self.device)
                    for key, value in inputs.items()
                }

                with torch.inference_mode():
                    outputs = self.model(**inputs)
                    probabilities = torch.softmax(
                        outputs.logits,
                        dim=-1
                    )

                    predicted_class = torch.argmax(
                        probabilities,
                        dim=-1
                    ).item()

                confidence = probabilities[0][predicted_class].item()

                prediction_data = {
                    "prediction": self.labels[predicted_class],
                    "confidence": round(confidence, 4)
                }

                warnings = [
                    "Prediction is based on email text only.",
                    "Confidence is a model probability, not a guarantee."
                ]

            evidence = self.evidence_detector.detect(email_text)

            warnings.append(
                "Evidence phrases are indicators, not proof of phishing."
            )

            return {
                "module": "nlp",
                "status": "success",
                "data": prediction_data,
                "evidence": evidence,
                "warnings": warnings,
                "error": None
            }

        except Exception as exc:
            return {
                "module": "nlp",
                "status": "error",
                "data": None,
                "evidence": [],
                "warnings": [],
                "error": str(exc)
            }

