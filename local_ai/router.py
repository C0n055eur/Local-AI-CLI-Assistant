"""
AI Routing Engine
------------------
Evaluates active user policy (settings.json) against the detected sensitivity
tier of each event and issues an explicit routing verdict before any processing
or network call occurs.

Verdict paths
  local_ai  — processed entirely on-device (rule-based extractor)
  cloud_ai  — sent to Anthropic API for richer extraction
  blocked   — reserved for future hard-block policies (e.g. compliance mode)
"""

import json
from pathlib import Path
from typing import Any, Dict

_DEFAULT_SETTINGS: Dict[str, Any] = {
    "cloud_ai_enabled": False,
    "send_personal_data_to_cloud": False,
    "send_confidential_data_to_cloud": False,
    "send_secret_data_to_cloud": False,
}

# Maps sensitivity tier → settings key that gates cloud transit
_CLOUD_GATE: Dict[str, str] = {
    "secret":       "send_secret_data_to_cloud",
    "confidential": "send_confidential_data_to_cloud",
    "personal":     "send_personal_data_to_cloud",
}


def load_settings(settings_path: str = "settings.json") -> Dict[str, Any]:
    """Load user policy from settings.json; merge with safe defaults."""
    path = Path(settings_path)
    if path.exists():
        with open(path) as f:
            user_cfg = json.load(f)
        return {**_DEFAULT_SETTINGS, **user_cfg}
    return dict(_DEFAULT_SETTINGS)


def route(sensitivity: str, settings: Dict[str, Any]) -> Dict[str, Any]:
    """
    Issue a routing verdict for a given sensitivity tier + active settings.

    Returns a dict:
      {
        "path":        "local_ai" | "cloud_ai" | "blocked",
        "reason":      str,
        "blocked":     bool,
        "sensitivity": str,
        "settings_snapshot": {...}   # only the relevant flags
      }
    """
    snapshot = {
        "cloud_ai_enabled":              settings.get("cloud_ai_enabled", False),
        "send_personal_data_to_cloud":   settings.get("send_personal_data_to_cloud", False),
        "send_confidential_data_to_cloud": settings.get("send_confidential_data_to_cloud", False),
        "send_secret_data_to_cloud":     settings.get("send_secret_data_to_cloud", False),
    }

    # --- Gate 1: global cloud toggle ---
    if not settings.get("cloud_ai_enabled", False):
        return _verdict(
            path="local_ai",
            reason="cloud_ai_enabled is false. All processing routed locally.",
            blocked=False,
            sensitivity=sensitivity,
            snapshot=snapshot,
        )

    # --- Gate 2: per-sensitivity data-transit policy ---
    gate_key = _CLOUD_GATE.get(sensitivity)
    if gate_key and not settings.get(gate_key, False):
        return _verdict(
            path="local_ai",
            reason=(
                f"cloud_ai_enabled is true, but '{gate_key}' is false. "
                f"{sensitivity.upper()} data must not transit to cloud — routing locally."
            ),
            blocked=False,
            sensitivity=sensitivity,
            snapshot=snapshot,
        )

    # --- All gates passed: cloud permitted ---
    return _verdict(
        path="cloud_ai",
        reason=(
            f"cloud_ai_enabled is true and '{gate_key or 'public_data'}' permits cloud "
            f"transit for {sensitivity.upper()} data."
        ),
        blocked=False,
        sensitivity=sensitivity,
        snapshot=snapshot,
    )


def _verdict(
    path: str,
    reason: str,
    blocked: bool,
    sensitivity: str,
    snapshot: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "path":              path,
        "reason":            reason,
        "blocked":           blocked,
        "sensitivity":       sensitivity,
        "settings_snapshot": snapshot,
    }
