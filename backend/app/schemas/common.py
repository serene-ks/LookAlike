from __future__ import annotations

from enum import Enum


class SeverityLevel(str, Enum):
    BENIGN = "BENIGN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuthStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SOFTFAIL = "SOFTFAIL"
    NEUTRAL = "NEUTRAL"
    NONE = "NONE"
    TEMPERROR = "TEMPERROR"
    PERMERROR = "PERMERROR"
    UNDEFINED = "Undefined"  # Synopsis Section 2.3 & Section 7: missing headers/DNS = Undefined


class SignalStatus(str, Enum):
    DETECTED = "DETECTED"
    CLEAN = "CLEAN"
    UNDEFINED = "UNDEFINED"
    SKIPPED = "SKIPPED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class AnalystVerdict(str, Enum):
    PENDING_TRIAGE = "PENDING_TRIAGE"
    CONFIRMED_PHISHING = "CONFIRMED_PHISHING"
    BENIGN_FP = "BENIGN_FP"
    ESCALATED = "ESCALATED"


class JourneyType(str, Enum):
    EMAIL = "EMAIL_INVESTIGATION"
    WEBPAGE = "WEBPAGE_BRAND_INVESTIGATION"
    MULTIMODAL = "COMPREHENSIVE_MULTIMODAL"
