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
    """Extractive summary: first two sentences, capped at 220 chars."""
    sentences = re.split(r"(?<=[.!?])\s+", content.strip())
    summary = " ".join(sentences[:2]).strip()
    if len(summary) > 220:
        summary = summary[:217] + "..."
    return summary or content[:220]


# ---------------------------------------------------------------------------
# Cloud extractor (Anthropic API)
# ---------------------------------------------------------------------------

def extract_cloud(event: Dict[str, Any], sensitivity: str) -> Dict[str, Any]:
    """
    Structured memory extraction via Anthropic Claude.
    Called ONLY when the routing verdict is cloud_ai.
    Raises on API error — caller should catch and fall back to extract_local.
    """
    import anthropic  # import here; only needed on the cloud path

    client = anthropic.Anthropic()

    prompt = f"""You are a memory extraction assistant. Extract structured information from the workstation event below.

Event type : {event.get("type")}
App        : {event.get("app")}
Source     : {event.get("source")}
Content    : {event.get("content")}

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
