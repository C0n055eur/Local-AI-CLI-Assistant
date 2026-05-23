"""
Event Ingestion
----------------
Loads raw JSON event arrays from disk, validates schema, and returns
a clean list of normalised event dicts ready for the pipeline.

No network calls. No classification. No storage writes.
Strict validation prevents malformed or oversized payloads from
reaching downstream components (defence against prompt-injection via
maliciously crafted event files).
"""

import json
from pathlib import Path
from typing import Any, Dict, List

SUPPORTED_TYPES = {"transcript", "note", "browser_metadata", "shell_history", "clipboard"}

# Hard cap on content length — prevents runaway token usage in cloud extractor
# and limits the blast radius of a prompt-injection attempt.
MAX_CONTENT_CHARS = 8_000


def load_events(file_path: str) -> List[Dict[str, Any]]:
    """
    Load and validate events from a JSON file.

    Returns a list of normalised event dicts. Invalid entries are skipped
    with a printed warning rather than aborting the whole batch.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Event file not found: {file_path}")

    with open(path, encoding="utf-8") as f:
        raw = json.load(f)

    if not isinstance(raw, list):
        raise ValueError("Event file must contain a top-level JSON array.")

    validated: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        try:
            validated.append(_validate(item))
        except ValueError as exc:
            print(f"  [!] Skipping event[{i}]: {exc}")

    return validated


def _validate(event: Any) -> Dict[str, Any]:
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object.")

    _require(event, "type")
    _require(event, "content")
    _require(event, "timestamp")

    content = str(event["content"]).strip()
    if not content:
        raise ValueError("'content' must not be empty.")
    if len(content) > MAX_CONTENT_CHARS:
        content = content[:MAX_CONTENT_CHARS]  # truncate silently

    return {
        "type":      str(event["type"]).strip(),
        "app":       str(event.get("app",    "unknown")).strip(),
        "source":    str(event.get("source", "unknown")).strip(),
        "content":   content,
        "timestamp": str(event["timestamp"]).strip(),
    }


def _require(event: Dict[str, Any], field: str) -> None:
    if field not in event or event[field] is None:
        raise ValueError(f"Missing required field '{field}'.")
