"""
Memory Extractor
-----------------
Two extraction paths — the router decides which runs:

  local_ai  →  extract_local()   Rule-based regex extraction, zero network I/O.
  cloud_ai  →  extract_cloud()   Anthropic API; only reachable after routing gate clears.

Both paths return the same dict shape:
  {
    "people":            [...],
    "projects":          [...],
    "topics":            [...],
    "summary":           "...",
    "sensitivity":       "...",
    "extraction_method": "local" | "cloud_ai",
  }
"""

import json
import re
from typing import Any, Dict, List

# ---------------------------------------------------------------------------
# Local (rule-based) extractor
# ---------------------------------------------------------------------------

# Common English stopwords unlikely to be meaningful topics/project names
_STOPWORDS = {
    "This", "That", "The", "And", "For", "With", "From", "Our", "We",
    "They", "Was", "Are", "Has", "Have", "Been", "But", "Not", "Can",
    "Also", "Into", "Onto", "About", "Should", "Would", "Could",
}

# Recognised technology terms worth surfacing as topics
_TECH_TERMS_RE = re.compile(
    r"\b(Stripe|AWS|GCP|Azure|OAuth|JWT|API|SQL|Redis|Postgres|PostgreSQL|"
    r"Docker|Kubernetes|GraphQL|REST|gRPC|Slack|Obsidian|Chrome|GitHub|"
    r"Python|TypeScript|React|Node|Django|FastAPI|Terraform|Ansible)\b"
)

# Patterns for confidential content to redact
_REDACTION_PATTERNS = [
    # API keys and tokens (sk_, pk_, Bearer, etc.)
    (r"\b(?:sk|pk|api|secret|token|key)_[A-Za-z0-9]{20,}\b", "[REDACTED_KEY]"),
    # AWS secret keys
    (r"(?:aws_secret_access_key|AKIA[0-9A-Z]{16})", "[REDACTED_AWS]"),
    # Bearer/JWT tokens
    (r"\bBearer\s+[A-Za-z0-9\-_.]+", "[REDACTED_TOKEN]"),
    (r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[REDACTED_JWT]"),
    # Password patterns
    (r"(?:password|passwd|pwd)\s*[=:]\s*[^\s]+", "[REDACTED_PASSWORD]"),
    # Database connection strings (basic)
    (r"(?:mysql|postgresql|mongodb)://[^\s]+", "[REDACTED_CONNECTION_STRING]"),
    # Credit card numbers (16 digits)
    (r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "[REDACTED_CARD]"),
    # Social Security Number (XXX-XX-XXXX pattern)
    (r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
    # Phone numbers (basic)
    (r"\b(?:\+?\d{1,3}[-.\s]?)?\(?[\d]{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", "[REDACTED_PHONE]"),
    # Private keys (PEM format markers)
    (r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |DSA |EC )?PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
    # Generic secret/key=value patterns
    (r"(?:secret|api_key|apikey|access_key|private_key)\s*[=:]\s*['\"]?[^\s'\"]+['\"]?", "[REDACTED_SECRET]"),
    # Patient/Account/Reference IDs (ID XXX-XXX-XX, ID-123-ABC, Patient ID 908-112-AC, etc.)
    (r"\b(?:patient|account|employee|user|record|reference|member)\s+(?:id|number)\s+[A-Z0-9]{3,}(?:[-_][A-Z0-9]{2,})*\b", "[REDACTED_ID]"),
    # Generic ID patterns (ID followed by alphanumeric)
    (r"\bID[\s-]?[A-Z0-9]{3,}(?:[-_][A-Z0-9]{2,})*\b", "[REDACTED_ID]"),
    # Medical/Healthcare IDs and patient identifiers
    (r"\b(?:MRN|EMR|EHR|Chart\s+Number)[\s-]?[A-Z0-9]{3,}(?:[-_][A-Z0-9]{2,})*\b", "[REDACTED_MEDICAL_ID]"),
]


def extract_local(event: Dict[str, Any], sensitivity: str) -> Dict[str, Any]:
    """Rule-based extraction — no network calls."""
    content: str = event.get("content", "")

    return {
        "people":            _extract_people(content),
        "projects":          _extract_projects(content, event),
        "topics":            _extract_topics(content),
        "summary":           _summarise(content),
        "sensitivity":       sensitivity,
        "extraction_method": "local",
    }


def _extract_people(content: str) -> List[str]:
    """Find person names via common attribution patterns."""
    patterns = [
        r"\b([A-Z][a-z]{1,20})\s+(?:said|mentioned|suggested|noted|reported|asked|told|wrote)",
        r"(?:from|by|with|per)\s+([A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20})\b",
    ]
    people: set = set()
    for pat in patterns:
        for m in re.finditer(pat, content):
            name = m.group(1).strip()
            if name not in _STOPWORDS and len(name) > 2:
                people.add(name)
    return sorted(people)


def _extract_projects(content: str, event: Dict[str, Any]) -> List[str]:
    """Extract likely project / product / page names."""
    projects: set = set()

    # Patterns like "the Pricing Page", "the Payment Portal"
    for m in re.finditer(
        r"\bthe\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)*)\s+(?:page|module|service|project|feature|portal|dashboard|system)\b",
        content,
    ):
        projects.add(m.group(1).strip())

    # Multi-word proper nouns followed by product-like nouns
    for m in re.finditer(
        r"\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\s+(?:portal|dashboard|platform|pipeline)\b",
        content,
    ):
        projects.add(m.group(1).strip())

    return sorted(projects)


def _extract_topics(content: str) -> List[str]:
    """Extract technology terms + capitalised nouns as topics."""
    topics: set = set()

    # Recognised tech stack terms
    for m in _TECH_TERMS_RE.finditer(content):
        topics.add(m.group(0))

    # Other capitalised tokens (≥4 chars) not in stopwords
    for m in re.finditer(r"\b([A-Z][a-zA-Z]{3,})\b", content):
        word = m.group(1)
        if word not in _STOPWORDS and word not in topics:
            topics.add(word)
            if len(topics) >= 10:  # cap to avoid noise
                break

    return sorted(topics)


def _summarise(content: str) -> str:
    """Extractive summary: first two sentences, capped at 220 chars. Redacts confidential content."""
    sentences = re.split(r"(?<=[.!?])\s+", content.strip())
    summary = " ".join(sentences[:2]).strip()
    if len(summary) > 220:
        summary = summary[:217] + "..."
    
    # Apply redaction to remove confidential content
    summary = _redact(summary)
    
    return summary or _redact(content[:220])


def _redact(text: str) -> str:
    """Remove or mask confidential content like API keys, passwords, IDs, etc."""
    for pattern, replacement in _REDACTION_PATTERNS:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text


# ---------------------------------------------------------------------------
# Cloud extractor (Anthropic API)
# ---------------------------------------------------------------------------

def extract_cloud(event: Dict[str, Any], sensitivity: str) -> Dict[str, Any]:
    """
    Structured memory extraction via Anthropic Claude.
    Called ONLY when the routing verdict is cloud_ai.
    Redacts confidential content before sending to API.
    Raises on API error — caller should catch and fall back to extract_local.
    """
    import anthropic  # import here; only needed on the cloud path

    client = anthropic.Anthropic()

    # Redact sensitive content from event before sending to cloud
    redacted_content = _redact(event.get("content", ""))

    prompt = f"""You are a memory extraction assistant. Extract structured information from the workstation event below.

Event type : {event.get("type")}
App        : {event.get("app")}
Source     : {event.get("source")}
Content    : {redacted_content}

Return ONLY a valid JSON object — no markdown fences, no preamble — with exactly these fields:
{{
  "people"  : ["list of person names explicitly mentioned"],
  "projects": ["list of project, product, or feature names"],
  "topics"  : ["list of key topics, technologies, or concepts"],
  "summary" : "one or two sentence factual summary of the key information"
}}"""

    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=512,
        messages=[{"role": "user", "content": prompt}],
    )

    raw = response.content[0].text.strip()
    # Strip accidental markdown fences
    raw = re.sub(r"^```(?:json)?\s*", "", raw)
    raw = re.sub(r"\s*```$", "", raw)

    parsed: Dict[str, Any] = json.loads(raw)
    parsed["sensitivity"]       = sensitivity
    parsed["extraction_method"] = "cloud_ai"
    return parsed
