from __future__ import annotations

import math
import re
from pathlib import Path

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.schemas.nlp import LinguisticSpan, NLPIntentResult

logger = get_logger(__name__)

# Calibrated multi-vector social-engineering signal lexicon (supports <= 30ms local CPU inference
# and serves as the zero-dependency fallback when ONNX DeBERTa/DistilBERT weights are not mounted).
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
    ],
    "coercion": [
        (r"\baccount\s+(?:will\s+be\s+)?(?:suspended|locked|disabled|terminated|restricted|closed)\b", 0.48),
        (r"\bimmediate\s+account\s+suspension\b", 0.50),
        (r"\bunauthorized\s+(?:access|login|sign[- ]?in|activity)\b", 0.36),
        (r"\bsecurity\s+(?:alert|breach|violation|hold)\b", 0.32),
        (r"\bfailure\s+to\s+(?:verify|comply|update)\b", 0.40),
        (r"\bpermanent(?:ly)?\s+(?:deleted|suspended|locked|lost)\b", 0.44),
        (r"\blegal\s+action\b", 0.38),
    ],
    "credential_prompt": [
        (r"\bverify\s+your\s+(?:account|identity|password|credentials|login|email)\b", 0.46),
        (r"\bconfirm\s+your\s+(?:password|identity|account|credentials|pin|otp)\b", 0.46),
        (r"\b(?:re-?enter|update|reset|validate)\s+your\s+(?:password|credentials|login)\b", 0.45),
        (r"\bsign\s+in\s+(?:here|below|now|to\s+continue|to\s+verify)\b", 0.34),
        (r"\bclick\s+(?:here|below|the\s+link)\s+to\s+(?:login|verify|unlock|restore)\b", 0.42),
        (r"\bmfa|2fa|one[- ]time\s+(?:code|password)|security\s+code\b", 0.25),
        (r"\bauthentication\s+required\b", 0.34),
    ],
    "financial_prompt": [
        (r"\b(?:invoice|payment|billing|wire\s+transfer|remittance)\s+(?:overdue|failed|declined|pending|update)\b", 0.42),
        (r"\bupdate\s+(?:your\s+)?(?:payment|billing|credit\s+card|bank)\s+(?:method|details|information)\b", 0.48),
        (r"\btax\s+refund\b", 0.35),
        (r"\bdirect\s+deposit\b", 0.30),
        (r"\bpayroll\b", 0.28),
        (r"\bgift\s+card\b", 0.36),
    ],
}


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


class NLPEngine:
    """Transformer (ONNX DeBERTa/DistilBERT) + Calibrated Local Social-Engineering Classifier."""

    def __init__(self) -> None:
        self._onnx_session = None
        self._tokenizer = None
        self._backend_name = "calibrated_local_classifier"
        self._try_load_onnx()

    def _try_load_onnx(self) -> None:
        settings = get_settings()
        if not settings.nlp_onnx_model_path:
            return
        model_path = Path(settings.nlp_onnx_model_path)
        if not model_path.exists():
            logger.warning("Configured NLP ONNX model not found at %s; using calibrated local classifier.", model_path)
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
            logger.warning("ONNX NLP initialization failed (%s); falling back to calibrated local classifier.", exc)
            self._onnx_session = None
            self._tokenizer = None
            self._backend_name = "calibrated_local_classifier"

    def analyze(self, subject: str | None = None, body_text: str | None = None) -> NLPIntentResult:
        with measure_latency_ms() as timer:
            combined = "\n".join(part.strip() for part in (subject or "", body_text or "") if part and part.strip())
            if not combined:
                return NLPIntentResult(present=False, model_backend=self._backend_name, latency_ms=timer["ms"])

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
                    # Pad/map if binary or 4-head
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
                        latency_ms=timer["ms"],
                    )
                except Exception as exc:
                    logger.warning("ONNX NLP runtime error (%s); using calibrated local fallback.", exc)

            spans = self._extract_spans(combined)
            raw_sums = {"urgency": 0.0, "coercion": 0.0, "credential_prompt": 0.0, "financial_prompt": 0.0}
            for sp in spans:
                raw_sums[sp.category] += sp.weight

            # Calibrated logistic mapping (maps 0 -> ~0.04, 0.45 -> ~0.65, 0.85+ -> ~0.94+)
            urgency = round(_sigmoid((raw_sums["urgency"] - 0.30) * 5.2), 3) if raw_sums["urgency"] > 0 else 0.02
            coercion = round(_sigmoid((raw_sums["coercion"] - 0.30) * 5.2), 3) if raw_sums["coercion"] > 0 else 0.02
            cred = round(_sigmoid((raw_sums["credential_prompt"] - 0.28) * 5.2), 3) if raw_sums["credential_prompt"] > 0 else 0.02
            fin = round(_sigmoid((raw_sums["financial_prompt"] - 0.30) * 5.0), 3) if raw_sums["financial_prompt"] > 0 else 0.02

            # High-water weighted fusion across NLP vectors
            top_vec = max(urgency, coercion, cred, fin)
            weighted = 0.28 * urgency + 0.28 * coercion + 0.32 * cred + 0.12 * fin
            overall = round(min(1.0, 0.55 * top_vec + 0.45 * weighted), 3)

            return NLPIntentResult(
                present=True,
                model_backend=self._backend_name,
                urgency_score=urgency,
                coercion_score=coercion,
                credential_prompt_score=cred,
                financial_prompt_score=fin,
                overall_nlp_risk=overall,
                intent_label=self._classify_intent_label(urgency, coercion, cred, fin),
                evidence_spans=spans,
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
    def _classify_intent_label(urgency: float, coercion: float, cred: float, fin: float) -> str:
        if cred >= 0.60 and (urgency >= 0.55 or coercion >= 0.55):
            return "COERCIVE_CREDENTIAL_HARVESTING"
        if cred >= 0.60:
            return "CREDENTIAL_SOLICITATION"
        if fin >= 0.60:
            return "FINANCIAL_BEC_PROMPT"
        if coercion >= 0.60 or urgency >= 0.65:
            return "SOCIAL_ENGINEERING_COERCION"
        return "BENIGN_INFORMATIONAL"


_nlp_engine: NLPEngine | None = None


def get_nlp_engine() -> NLPEngine:
    global _nlp_engine
    if _nlp_engine is None:
        _nlp_engine = NLPEngine()
    return _nlp_engine
