"""
Privacy Sensitivity Classifier
-------------------------------
Fully local, rule-based classification. No network calls ever made here.
Evaluated in strict priority order: secret > personal > confidential > public.
"""

import re
from typing import Tuple

# ---------------------------------------------------------------------------
# Pattern banks — ordered from most to least specific within each tier
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = [
    # Explicit credential nouns
    r"\b(api[_\s]?key|secret[_\s]?key|private[_\s]?key|access[_\s]?token|auth[_\s]?token)\b",
    r"\b(password|passwd|passphrase|credentials?)\b",
    # Service + key/secret combo
    r"\b(stripe|twilio|sendgrid|openai|aws|gcp|azure|github)\b.{0,40}\b(key|secret|token)\b",
    # Known key formats
    r"\bsk[-_][a-zA-Z0-9]{16,}\b",   # Stripe-style secret key
    r"\bghp_[a-zA-Z0-9]{36}\b",      # GitHub PAT
    # Generic long hex/base64 strings in a credentials context
    r"\b(database\s+url|db\s+password|connection\s+string|dsn)\b",
]

_PERSONAL_PATTERNS = [
    # Health / medical
    r"\b(patient|health|medical|diagnosis|diagnos[ei]s|prescription|therapy|therapist)\b",
    r"\b(blood\s+(pressure|type|sugar|count)|heart\s+rate|vitals?|symptom|bmi|weight\s+kg)\b",
    # Identity documents
    r"\b(ssn|social\s+security|passport\s+(no|number)|driver.?s?\s+licen[sc]e|national\s+id)\b",
    # Patient / person IDs
    r"\b\d{3}[-\s]?\d{3}[-\s]?[A-Z]{2,3}\b",
    # Explicit private-conversation signals
    r"\b(private\s+conversation|personal\s+(message|chat|dm|log))\b",
]

_CONFIDENTIAL_PATTERNS = [
    # Business strategy / roadmap
    r"\b(roadmap|product\s+launch|go[-\s]?to[-\s]?market|launch\s+date)\b",
    r"\b(public\s+(launch|release)|press\s+release|marketing\s+(strategy|plan|roadmap))\b",
    # Financials
    r"\b(revenue|profit|earnings|quarterly\s+results?|Q[1-4]\s+\d{4}|financial\s+(metric|data|result))\b",
    r"\b(budget|runway|burn\s+rate|arr|mrr|valuation)\b",
    # Corporate events / IP
    r"\b(m&a|acquisition|merger|ipo|fundrais|series\s+[a-d])\b",
    r"\b(proprietary|internal\s+(only|document|portal)|nda|trade\s+secret)\b",
]


def classify(content: str) -> Tuple[str, str]:
    """
    Classify the privacy sensitivity of raw content.

    Returns
    -------
    (tier, explanation) where tier ∈ {"secret", "confidential", "personal", "public"}
    """
    checks = [
        (_SECRET_PATTERNS,       "secret",       _explain_secret),
        (_PERSONAL_PATTERNS,     "personal",     _explain_personal),
        (_CONFIDENTIAL_PATTERNS, "confidential", _explain_confidential),
    ]

    for patterns, tier, explainer in checks:
        for pattern in patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return tier, explainer(match.group(0))

    return "public", "No sensitive patterns detected; content appears to be general or public-facing."


# ---------------------------------------------------------------------------
# Explanation helpers
# ---------------------------------------------------------------------------

def _explain_secret(matched: str) -> str:
    return (
        f"Matched secret pattern '{matched}'. Content references API keys, tokens, "
        "passwords, or credentials — classified as SECRET."
    )


def _explain_personal(matched: str) -> str:
    return (
        f"Matched personal pattern '{matched}'. Content contains health/medical context, "
        "identity documents, or private personal identifiers — classified as PERSONAL."
    )


def _explain_confidential(matched: str) -> str:
    return (
        f"Matched confidential pattern '{matched}'. Content references internal business "
        "strategy, financial metrics, or proprietary roadmap data — classified as CONFIDENTIAL."
    )
