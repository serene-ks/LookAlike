from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.schemas.nlp import LinguisticSpan, NLPIntentResult

logger = get_logger(__name__)

VECTOR_PATTERNS: dict[str, list[tuple[str, float]]] = {
    "urgency": [
        (r"\bwithin\s+(?:\d+\s+)?(?:hours?|hrs?|minutes?|mins?|24h|48h)\b", 0.42),
        (r"\bimmediate(?:ly)?\s+(?:action|attention|verification|response|update)\b", 0.40),
        (r"\burgent(?:ly)?\b", 0.28),
        (r"\bact\s+now\b", 0.34),
        (r"\bexpires?\s+(?:today|soon|in\s+\d+)\b", 0.35),
        (r"\bfinal\s+(?:warning|notice|reminder)\b", 0.38),
        (r"\btime[- ]sensitive\b", 0.30),
        (r"\brequired\s+immediately\b", 0.35),
        (r"\bas\s+soon\s+as\s+possible\b", 0.28),
        (r"\bwithout\s+delay\b", 0.30),
        (r"\blimited\s+time\b", 0.28),
    ],
    "coercion": [
        (r"\baccount\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|locked|disabled|terminated|restricted|closed)\b", 0.48),
        (r"\bimmediate\s+account\s+suspension\b", 0.50),
        (r"\bunauthorized\s+(?:access|login|sign[- ]?in|activity)\b", 0.36),
        (r"\bunusual\s+activity\b", 0.34),
        (r"\bsecurity\s+(?:alert|breach|violation|hold)\b", 0.32),
        (r"\bfailure\s+to\s+(?:verify|comply|update)\b", 0.40),
        (r"\bpermanent(?:ly)?\s+(?:deleted|suspended|locked|lost)\b", 0.44),
        (r"\blegal\s+action\b", 0.38),
    ],
    "credential_prompt": [
        (r"\bverify\s+your\s+(?:account|identity|password|credentials|login|email)\b", 0.46),
        (r"\bconfirm\s+your\s+(?:password|identity|account|credentials|pin|otp)\b", 0.46),
        (r"\b(?:re-?enter|update|reset|validate|review)\s+your\s+(?:password|credentials|login|identity|account)\b", 0.45),
        (r"\baccount\s+requires\s+verification\b", 0.42),
        (r"\bsign\s+in\s+(?:here|below|now|to\s+continue|to\s+verify)\b", 0.34),
        (r"\bclick\s+(?:here|below|the\s+link)\b", 0.32),
        (r"\bclick\s+(?:here|below|the\s+link)\s+to\s+(?:login|verify|unlock|restore)\b", 0.42),
        (r"\bmfa|2fa|one[- ]time\s+(?:code|password)|security\s+code\b", 0.25),
        (r"\bauthentication\s+required\b", 0.34),
    ],
    "financial_prompt": [
        (r"\b(?:invoice|payment|billing|wire\s+transfer|remittance)\s+(?:overdue|failed|declined|pending|update)\b", 0.42),
        (r"\bupdate\s+(?:your\s+)?(?:payment|billing|credit\s+card|bank)\s+(?:method|details|information)\b", 0.48),
        (r"\bbank\s+account\s+details\b", 0.44),
        (r"\btax\s+refund\b", 0.35),
        (r"\bdirect\s+deposit\b", 0.30),
        (r"\bpayroll\b", 0.28),
        (r"\bgift\s+card\b", 0.36),
    ],
}


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


class NLPEngine:
    """Fine-tuned DistilBERT (wizm0hit/lookalike-distilbert-phishing) + ONNX + Calibrated Local Classifier."""

    def __init__(self) -> None:
        self._onnx_session = None
        self._tokenizer = None
        self._hf_model = None
        self._hf_tokenizer = None
        self._device = "cpu"
        self._evidence_detector = None
        self._backend_name = "calibrated_local_classifier"
        self._init_evidence_detector()
        self._try_load_onnx()
        if self._onnx_session is None:
            self._try_load_distilbert()

    def _init_evidence_detector(self) -> None:
        try:
            from nlp.evidence_detector import EmailEvidenceDetector

            self._evidence_detector = EmailEvidenceDetector()
        except Exception:
            self._evidence_detector = None

    def _try_load_onnx(self) -> None:
        settings = get_settings()
        if not settings.nlp_onnx_model_path:
            return
        model_path = Path(settings.nlp_onnx_model_path)
        if not model_path.exists():
            logger.warning("Configured NLP ONNX model not found at %s; checking DistilBERT/fallback.", model_path)
            return
        try:
            import onnxruntime as ort  # type: ignore
            from transformers import AutoTokenizer  # type: ignore

            self._onnx_session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            tok_path = settings.nlp_tokenizer_path or str(model_path.parent)
            self._tokenizer = AutoTokenizer.from_pretrained(tok_path, local_files_only=True)
            self._backend_name = "onnx_deberta"
            logger.info("Loaded local ONNX NLP model from %s", model_path)
        except Exception as exc:
            logger.warning("ONNX NLP initialization failed (%s); falling back.", exc)
            self._onnx_session = None
            self._tokenizer = None

    def _try_load_distilbert(self) -> None:
        settings = get_settings()
        if not settings.enable_distilbert_nlp:
            return
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            local_dir = settings.resolved_path(settings.distilbert_local_dir)
            legacy_dir = settings.base_dir / "nlp" / "models" / "distilbert_phishing_model"
            if (local_dir / "config.json").is_file() and (local_dir / "model.safetensors").is_file():
                model_source = str(local_dir)
                local_only = True
            elif (legacy_dir / "config.json").is_file():
                model_source = str(legacy_dir)
                local_only = True
            else:
                model_source = settings.distilbert_model_id
                local_only = False

            self._device = "cuda" if torch.cuda.is_available() else "cpu"
            self._hf_tokenizer = AutoTokenizer.from_pretrained(model_source, local_files_only=local_only)
            self._hf_model = AutoModelForSequenceClassification.from_pretrained(
                model_source, local_files_only=local_only
            )
            self._hf_model.to(self._device)
            self._hf_model.eval()
            self._backend_name = "distilbert_phishing"
            logger.info("Loaded DistilBERT phishing classifier (%s) on %s", model_source, self._device)
        except Exception as exc:
            logger.warning("DistilBERT initialization unavailable (%s); using calibrated local classifier.", exc)
            self._hf_model = None
            self._hf_tokenizer = None
            self._backend_name = "calibrated_local_classifier"

    def _infer_distilbert(self, text: str) -> tuple[str, float, float, list[str]]:
        """Run DistilBERT inference with overlapping 384-token chunking for long emails."""
        import torch

        assert self._hf_tokenizer is not None and self._hf_model is not None
        warnings = [
            "Prediction is based on email text only.",
            "Confidence is a model probability, not a guarantee.",
            "Evidence phrases are indicators, not proof of phishing.",
        ]

        token_ids = self._hf_tokenizer(text, add_special_tokens=False, truncation=False)["input_ids"]
        if len(token_ids) > 510:
            chunk_size = 384
            step = 320
            max_phish_prob = 0.0
            for start in range(0, len(token_ids), step):
                chunk = token_ids[start : start + chunk_size]
                if not chunk:
                    break
                chunk_text = self._hf_tokenizer.decode(
                    chunk, skip_special_tokens=True, clean_up_tokenization_spaces=False
                )
                inputs = self._hf_tokenizer(
                    chunk_text, truncation=True, max_length=512, return_tensors="pt"
                )
                inputs = {k: v.to(self._device) for k, v in inputs.items()}
                with torch.inference_mode():
                    logits = self._hf_model(**inputs).logits
                    probs = torch.softmax(logits, dim=-1)[0]
                max_phish_prob = max(max_phish_prob, float(probs[1].item()))
                if start + chunk_size >= len(token_ids):
                    break
            pred_label = "PHISHING" if max_phish_prob >= 0.5 else "SAFE"
            conf = max_phish_prob if pred_label == "PHISHING" else (1.0 - max_phish_prob)
            warnings.insert(0, "Long email processed using overlapping chunks.")
            return pred_label, round(conf, 4), round(max_phish_prob, 4), warnings

        inputs = self._hf_tokenizer(
            text, truncation=True, max_length=512, padding=True, return_tensors="pt"
        )
        inputs = {k: v.to(self._device) for k, v in inputs.items()}
        with torch.inference_mode():
            logits = self._hf_model(**inputs).logits
            probs = torch.softmax(logits, dim=-1)[0]
        phish_prob = float(probs[1].item())
        pred_idx = int(torch.argmax(probs, dim=-1).item())
        pred_label = "PHISHING" if pred_idx == 1 else "SAFE"
        conf = float(probs[pred_idx].item())
        return pred_label, round(conf, 4), round(phish_prob, 4), warnings

    def analyze(self, subject: str | None = None, body_text: str | None = None) -> NLPIntentResult:
        with measure_latency_ms() as timer:
            combined = "\n".join(part.strip() for part in (subject or "", body_text or "") if part and part.strip())
            if not combined:
                return NLPIntentResult(present=False, model_backend=self._backend_name, latency_ms=timer["ms"])

            evidence_phrases: list[dict[str, Any]] = []
            if self._evidence_detector is not None:
                evidence_phrases = self._evidence_detector.detect(combined)

            # Optional ONNX Transformer inference branch
            if self._onnx_session is not None and self._tokenizer is not None:
                try:
                    encoded = self._tokenizer(
                        combined[:2048],
                        truncation=True,
                        max_length=256,
                        return_tensors="np",
                    )
                    inputs = {k: v for k, v in encoded.items() if k in {i.name for i in self._onnx_session.get_inputs()}}
                    logits = self._onnx_session.run(None, inputs)[0][0]
                    probs = [float(_sigmoid(float(v))) for v in logits]
                    urgency = probs[0] if len(probs) >= 1 else 0.0
                    coercion = probs[1] if len(probs) >= 2 else urgency
                    cred = probs[2] if len(probs) >= 3 else urgency
                    fin = probs[3] if len(probs) >= 4 else 0.0
                    spans = self._extract_spans(combined)
                    overall = round(min(1.0, 0.30 * urgency + 0.30 * coercion + 0.30 * cred + 0.10 * fin), 3)
                    return NLPIntentResult(
                        present=True,
                        model_backend=self._backend_name,
                        urgency_score=round(urgency, 3),
                        coercion_score=round(coercion, 3),
                        credential_prompt_score=round(cred, 3),
                        financial_prompt_score=round(fin, 3),
                        overall_nlp_risk=overall,
                        intent_label=self._classify_intent_label(urgency, coercion, cred, fin),
                        evidence_spans=spans,
                        evidence_phrases=evidence_phrases,
                        latency_ms=timer["ms"],
                    )
                except Exception as exc:
                    logger.warning("ONNX NLP runtime error (%s); using fallback.", exc)

            # Multi-vector linguistic scoring (used both standalone and alongside DistilBERT)
            spans = self._extract_spans(combined)
            raw_sums = {"urgency": 0.0, "coercion": 0.0, "credential_prompt": 0.0, "financial_prompt": 0.0}
            for sp in spans:
                raw_sums[sp.category] += sp.weight

            urgency = round(_sigmoid((raw_sums["urgency"] - 0.30) * 5.2), 3) if raw_sums["urgency"] > 0 else 0.02
            coercion = round(_sigmoid((raw_sums["coercion"] - 0.30) * 5.2), 3) if raw_sums["coercion"] > 0 else 0.02
            cred = round(_sigmoid((raw_sums["credential_prompt"] - 0.28) * 5.2), 3) if raw_sums["credential_prompt"] > 0 else 0.02
            fin = round(_sigmoid((raw_sums["financial_prompt"] - 0.30) * 5.0), 3) if raw_sums["financial_prompt"] > 0 else 0.02

            top_vec = max(urgency, coercion, cred, fin)
            weighted = 0.28 * urgency + 0.28 * coercion + 0.32 * cred + 0.12 * fin
            heuristic_overall = round(min(1.0, 0.55 * top_vec + 0.45 * weighted), 3)

            distil_pred: str | None = None
            distil_conf: float | None = None
            warnings: list[str] = []
            overall = heuristic_overall
            backend_used = self._backend_name

            if self._hf_model is not None and self._hf_tokenizer is not None:
                try:
                    distil_pred, distil_conf, phish_prob, warnings = self._infer_distilbert(combined)
                    # Fuse DistilBERT probability with calibrated multi-vector risk
                    overall = round(min(1.0, max(0.0, 0.65 * phish_prob + 0.35 * heuristic_overall)), 3)
                    if distil_pred == "PHISHING" and phish_prob >= 0.75:
                        overall = max(overall, round(phish_prob * 0.92, 3))
                except Exception as exc:
                    logger.warning("DistilBERT inference failed (%s); falling back to local classifier.", exc)
                    backend_used = "calibrated_local_classifier"

            intent_label = self._classify_intent_label(urgency, coercion, cred, fin, distil_pred)

            return NLPIntentResult(
                present=True,
                model_backend=backend_used,
                urgency_score=urgency,
                coercion_score=coercion,
                credential_prompt_score=cred,
                financial_prompt_score=fin,
                overall_nlp_risk=overall,
                intent_label=intent_label,
                evidence_spans=spans,
                distilbert_prediction=distil_pred,
                distilbert_confidence=distil_conf,
                evidence_phrases=evidence_phrases,
                warnings=warnings,
                latency_ms=timer["ms"],
            )

    @staticmethod
    def _extract_spans(text: str) -> list[LinguisticSpan]:
        spans: list[LinguisticSpan] = []
        seen: set[tuple[str, str]] = set()
        for category, patterns in VECTOR_PATTERNS.items():
            for regex, weight in patterns:
                for match in re.finditer(regex, text, re.IGNORECASE):
                    phrase = " ".join(match.group(0).split())
                    key = (category, phrase.lower())
                    if key not in seen:
                        seen.add(key)
                        spans.append(LinguisticSpan(category=category, phrase=phrase, weight=weight))
        return spans

    @staticmethod
    def _classify_intent_label(
        urgency: float,
        coercion: float,
        cred: float,
        fin: float,
        distil_pred: str | None = None,
    ) -> str:
        if cred >= 0.60 and (urgency >= 0.55 or coercion >= 0.55):
            return "COERCIVE_CREDENTIAL_HARVESTING"
        if cred >= 0.60:
            return "CREDENTIAL_SOLICITATION"
        if fin >= 0.60:
            return "FINANCIAL_BEC_PROMPT"
        if coercion >= 0.60 or urgency >= 0.65:
            return "SOCIAL_ENGINEERING_COERCION"
        if distil_pred == "PHISHING":
            return "PHISHING_INTENT_DETECTED"
        return "BENIGN_INFORMATIONAL"


_nlp_engine: NLPEngine | None = None


def get_nlp_engine() -> NLPEngine:
    global _nlp_engine
    if _nlp_engine is None:
        _nlp_engine = NLPEngine()
    return _nlp_engine


def reset_nlp_engine() -> None:
    global _nlp_engine
    _nlp_engine = None
