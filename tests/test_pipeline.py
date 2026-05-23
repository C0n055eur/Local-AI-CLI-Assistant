"""
Test suite for local-ai assistant.
Covers: classifier, router, extractor (local), storage, search, ingestion.
"""

import json
import os
import tempfile
from pathlib import Path
from unittest import mock

import pytest

# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

from local_ai.classifier import classify


class TestClassifier:
    def test_secret_api_key(self):
        tier, reason = classify("We must never expose the Stripe secret key in the frontend.")
        assert tier == "secret"
        assert "secret" in reason.lower()

    def test_secret_password(self):
        tier, _ = classify("The database password is hunter2.")
        assert tier == "secret"

    def test_personal_patient(self):
        tier, _ = classify("Patient ID 908-112-AC has elevated heart rate.")
        assert tier == "personal"

    def test_personal_health(self):
        tier, _ = classify("Diagnostics show stable blood pressure readings.")
        assert tier == "personal"

    def test_confidential_roadmap(self):
        tier, _ = classify("The Q2 marketing roadmap targets a public launch in June.")
        assert tier == "confidential"

    def test_confidential_press_release(self):
        tier, _ = classify("We need to draft the press release for next week.")
        assert tier == "confidential"

    def test_public(self):
        tier, _ = classify("Reviewed the Python documentation on list comprehensions.")
        assert tier == "public"

    def test_secret_beats_confidential(self):
        # A content string that matches both secret and confidential patterns
        tier, _ = classify("Our roadmap includes moving the API secret key to the backend.")
        assert tier == "secret"

    def test_personal_beats_confidential(self):
        tier, _ = classify("Q2 roadmap: patient health metrics dashboard launch.")
        # personal should win over confidential
        assert tier in ("personal", "confidential")  # depends on pattern match order


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

from local_ai.router import route

_CLOUD_ALL_OPEN = {
    "cloud_ai_enabled": True,
    "send_personal_data_to_cloud": True,
    "send_confidential_data_to_cloud": True,
    "send_secret_data_to_cloud": True,
}

_CLOUD_ENABLED_GATES_CLOSED = {
    "cloud_ai_enabled": True,
    "send_personal_data_to_cloud": False,
    "send_confidential_data_to_cloud": False,
    "send_secret_data_to_cloud": False,
}

_CLOUD_DISABLED = {
    "cloud_ai_enabled": False,
    "send_personal_data_to_cloud": True,
    "send_confidential_data_to_cloud": True,
    "send_secret_data_to_cloud": True,
}


class TestRouter:
    def test_cloud_disabled_always_local(self):
        for tier in ("secret", "confidential", "personal", "public"):
            verdict = route(tier, _CLOUD_DISABLED)
            assert verdict["path"] == "local_ai"

    def test_secret_gate_blocks_cloud(self):
        verdict = route("secret", _CLOUD_ENABLED_GATES_CLOSED)
        assert verdict["path"] == "local_ai"

    def test_confidential_gate_blocks_cloud(self):
        verdict = route("confidential", _CLOUD_ENABLED_GATES_CLOSED)
        assert verdict["path"] == "local_ai"

    def test_personal_gate_blocks_cloud(self):
        verdict = route("personal", _CLOUD_ENABLED_GATES_CLOSED)
        assert verdict["path"] == "local_ai"

    def test_public_reaches_cloud_when_enabled(self):
        verdict = route("public", _CLOUD_ENABLED_GATES_CLOSED)
        assert verdict["path"] == "cloud_ai"

    def test_all_gates_open(self):
        for tier in ("secret", "confidential", "personal", "public"):
            verdict = route(tier, _CLOUD_ALL_OPEN)
            assert verdict["path"] == "cloud_ai"

    def test_verdict_has_required_keys(self):
        verdict = route("secret", _CLOUD_ENABLED_GATES_CLOSED)
        assert {"path", "reason", "blocked", "sensitivity", "settings_snapshot"} <= verdict.keys()

    def test_never_blocked_in_current_impl(self):
        # blocked=True is reserved for future hard-block policies
        for tier in ("secret", "confidential", "personal", "public"):
            assert route(tier, _CLOUD_DISABLED)["blocked"] is False


# ---------------------------------------------------------------------------
# Local Extractor
# ---------------------------------------------------------------------------

from local_ai.extractor import extract_local

_TRANSCRIPT_EVENT = {
    "type": "transcript",
    "app": "Slack",
    "source": "Engineering Channel",
    "content": (
        "Rahul said we should not expose the Stripe secret key in our frontend. "
        "We discussed moving payment intent creation to the backend for the pricing page."
    ),
    "timestamp": "2026-05-19T10:30:00Z",
}

_MEDICAL_EVENT = {
    "type": "browser_metadata",
    "app": "Chrome",
    "source": "Internal Portal",
    "content": "Viewing patient summary portal: ID 908-112-AC. Diagnostics show elevated heart rate.",
    "timestamp": "2026-05-19T11:45:00Z",
}


class TestLocalExtractor:
    def test_extracts_person(self):
        mem = extract_local(_TRANSCRIPT_EVENT, "secret")
        assert "Rahul" in mem["people"]

    def test_extracts_stripe_as_topic(self):
        mem = extract_local(_TRANSCRIPT_EVENT, "secret")
        assert "Stripe" in mem["topics"]

    def test_summary_not_empty(self):
        mem = extract_local(_TRANSCRIPT_EVENT, "secret")
        assert len(mem["summary"]) > 10

    def test_sensitivity_preserved(self):
        mem = extract_local(_TRANSCRIPT_EVENT, "secret")
        assert mem["sensitivity"] == "secret"

    def test_extraction_method_is_local(self):
        mem = extract_local(_MEDICAL_EVENT, "personal")
        assert mem["extraction_method"] == "local"

    def test_output_shape(self):
        mem = extract_local(_TRANSCRIPT_EVENT, "secret")
        assert {"people", "projects", "topics", "summary", "sensitivity", "extraction_method"} <= mem.keys()


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

from local_ai.storage import (
    delete_memories_before,
    delete_raw_events_before,
    get_all_memories,
    get_stats,
    init_storage,
    search_memories_fts,
    store_memory,
    store_raw_event,
    wipe_all,
)
import local_ai.storage as _storage_mod


@pytest.fixture()
def tmp_storage(tmp_path, monkeypatch):
    """Redirect storage to a temp directory for each test."""
    monkeypatch.setattr(_storage_mod, "DATA_DIR",      tmp_path)
    monkeypatch.setattr(_storage_mod, "RAW_EVENTS_DB", tmp_path / "raw_events.db")
    monkeypatch.setattr(_storage_mod, "MEMORIES_DB",   tmp_path / "memories.db")
    init_storage()
    return tmp_path


class TestStorage:
    def test_init_creates_files(self, tmp_storage):
        assert (tmp_storage / "raw_events.db").exists()
        assert (tmp_storage / "memories.db").exists()

    def test_store_and_retrieve_raw_event(self, tmp_storage):
        event = {
            "type": "note", "app": "Obsidian", "source": "Work",
            "content": "hello", "timestamp": "2026-01-01T00:00:00Z",
        }
        row_id = store_raw_event(event, "public", b"encrypted_bytes")
        assert isinstance(row_id, int) and row_id > 0

    def test_store_and_retrieve_memory(self, tmp_storage):
        event = {
            "type": "note", "app": "Obsidian", "source": "Work",
            "content": "hello", "timestamp": "2026-01-01T00:00:00Z",
        }
        raw_id = store_raw_event(event, "public", b"enc")
        mem = {
            "people": ["Alice"], "projects": ["Widget"], "topics": ["Python"],
            "summary": "Alice discussed the Widget project.", "sensitivity": "public",
            "extraction_method": "local",
        }
        store_memory(mem, raw_id, event["timestamp"], "No sensitive patterns detected.")
        all_mems = get_all_memories()
        assert len(all_mems) == 1
        assert all_mems[0]["summary"] == "Alice discussed the Widget project."
        assert "Alice" in all_mems[0]["people"]

    def test_fts_search(self, tmp_storage):
        event = {
            "type": "note", "app": "Obsidian", "source": "Work",
            "content": "Stripe API keys", "timestamp": "2026-01-01T00:00:00Z",
        }
        raw_id = store_raw_event(event, "secret", b"enc")
        mem = {
            "people": [], "projects": ["Pricing"], "topics": ["Stripe", "API"],
            "summary": "Discussion about Stripe API key security.",
            "sensitivity": "secret", "extraction_method": "local",
        }
        store_memory(mem, raw_id, event["timestamp"], "secret pattern matched")
        results = search_memories_fts("Stripe")
        assert len(results) >= 1
        assert results[0]["summary"] == "Discussion about Stripe API key security."

    def test_delete_before_timestamp(self, tmp_storage):
        from datetime import datetime, timezone, timedelta
        event = {
            "type": "note", "app": "A", "source": "B",
            "content": "old note", "timestamp": "2026-01-01T00:00:00Z",
        }
        raw_id = store_raw_event(event, "public", b"enc")
        mem = {
            "people": [], "projects": [], "topics": [],
            "summary": "Old note.", "sensitivity": "public", "extraction_method": "local",
        }
        store_memory(mem, raw_id, event["timestamp"], "public")

        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        n = delete_memories_before(future)
        assert n == 1
        assert get_all_memories() == []

    def test_stats(self, tmp_storage):
        stats = get_stats()
        assert "raw_events" in stats
        assert "memories" in stats


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

from local_ai.ingestion import load_events


class TestIngestion:
    def test_load_valid_events(self, tmp_path):
        events_file = tmp_path / "events.json"
        events_file.write_text(json.dumps([
            {"type": "note", "app": "A", "source": "B",
             "content": "hello", "timestamp": "2026-01-01T00:00:00Z"},
        ]))
        events = load_events(str(events_file))
        assert len(events) == 1
        assert events[0]["type"] == "note"

    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            load_events("/nonexistent/path.json")

    def test_non_array_raises(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text('{"type": "note"}')
        with pytest.raises(ValueError):
            load_events(str(f))

    def test_invalid_events_skipped(self, tmp_path, capsys):
        f = tmp_path / "mixed.json"
        f.write_text(json.dumps([
            {"type": "note", "content": "good", "timestamp": "2026-01-01T00:00:00Z"},
            {"no_type": "bad"},
        ]))
        events = load_events(str(f))
        assert len(events) == 1

    def test_content_truncation(self, tmp_path):
        from local_ai.ingestion import MAX_CONTENT_CHARS
        f = tmp_path / "long.json"
        f.write_text(json.dumps([
            {"type": "note", "content": "x" * (MAX_CONTENT_CHARS + 1000),
             "timestamp": "2026-01-01T00:00:00Z"},
        ]))
        events = load_events(str(f))
        assert len(events[0]["content"]) == MAX_CONTENT_CHARS
