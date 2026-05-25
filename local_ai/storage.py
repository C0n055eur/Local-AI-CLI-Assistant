"""
Storage Layer
--------------
Two physically isolated SQLite databases under ~/.local-ai/ (mode 0700):

  raw_events.db  — encrypted raw event blobs; untrusted, high-sensitivity.
  memories.db    — structured, extracted memories + FTS5 full-text index.

Rationale for two databases
  Raw events contain the original, unredacted user context (credentials may be
  present). Extracted memories are a distilled, structured view with PII already
  summarised. Keeping them in separate files means:
    • A process that only needs search never touches raw blobs.
    • Targeted deletion or key rotation can operate on one store independently.
    • File-level permissions can be tightened individually.

Schema notes
  - content_enc (raw_events) is a Fernet ciphertext blob, never stored in plaintext.
  - memories stores arrays as JSON text so they remain queryable without a JSON
    extension (SQLite JSON1 is not guaranteed on all builds).
  - FTS5 is kept in sync via INSERT/DELETE triggers; no manual rebuild needed.
"""

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

DATA_DIR       = Path.home() / ".local-ai"
RAW_EVENTS_DB  = DATA_DIR / "raw_events.db"
MEMORIES_DB    = DATA_DIR / "memories.db"


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------

def init_storage() -> None:
    """Create data directory and schema if they do not exist."""
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)          # enforce 700 even if dir already existed
    _init_raw_events()
    _init_memories()


def _init_raw_events() -> None:
    with _raw_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS raw_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type  TEXT    NOT NULL,
                app         TEXT,
                source      TEXT,
                content_enc BLOB    NOT NULL,
                sensitivity TEXT    NOT NULL,
                timestamp   TEXT    NOT NULL,
                ingested_at TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_raw_ingested   ON raw_events(ingested_at);
            CREATE INDEX IF NOT EXISTS idx_raw_sensitivity ON raw_events(sensitivity);
        """)
    _lock_file(RAW_EVENTS_DB)


def _init_memories() -> None:
    with _mem_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS memories (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                raw_event_id       INTEGER,
                people             TEXT,
                projects           TEXT,
                topics             TEXT,
                summary            TEXT NOT NULL,
                sensitivity        TEXT NOT NULL,
                sensitivity_reason TEXT,
                extraction_method  TEXT,
                event_timestamp    TEXT NOT NULL,
                created_at         TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_mem_created     ON memories(created_at);
            CREATE INDEX IF NOT EXISTS idx_mem_sensitivity ON memories(sensitivity);

            -- FTS5 virtual table for fast full-text search across key fields
            CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                summary,
                people,
                projects,
                topics,
                content='memories',
                content_rowid='id'
            );

            -- Keep FTS in sync automatically
            CREATE TRIGGER IF NOT EXISTS memories_ai
            AFTER INSERT ON memories BEGIN
                INSERT INTO memories_fts(rowid, summary, people, projects, topics)
                VALUES (new.id, new.summary, new.people, new.projects, new.topics);
            END;

            CREATE TRIGGER IF NOT EXISTS memories_ad
            AFTER DELETE ON memories BEGIN
                INSERT INTO memories_fts(memories_fts, rowid, summary, people, projects, topics)
                VALUES ('delete', old.id, old.summary, old.people, old.projects, old.topics);
            END;
        """)
    _lock_file(MEMORIES_DB)


# ---------------------------------------------------------------------------
# Write helpers
# ---------------------------------------------------------------------------

def store_raw_event(
    event: Dict[str, Any],
    sensitivity: str,
    encrypted_content: bytes,
) -> int:
    """Persist an encrypted raw event. Returns the new row id."""
    now = _now()
    with _raw_conn() as conn:
        cur = conn.execute(
            """INSERT INTO raw_events
               (event_type, app, source, content_enc, sensitivity, timestamp, ingested_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                event.get("type"),
                event.get("app"),
                event.get("source"),
                encrypted_content,
                sensitivity,
                event.get("timestamp"),
                now,
            ),
        )
        return cur.lastrowid  # type: ignore[return-value]


def store_memory(
    memory: Dict[str, Any],
    raw_event_id: int,
    event_timestamp: str,
    sensitivity_reason: str,
) -> int:
    """Persist a structured memory. Returns the new row id."""
    now = _now()
    with _mem_conn() as conn:
        cur = conn.execute(
            """INSERT INTO memories
               (raw_event_id, people, projects, topics, summary,
                sensitivity, sensitivity_reason, extraction_method,
                event_timestamp, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                raw_event_id,
                json.dumps(memory.get("people",   [])),
                json.dumps(memory.get("projects", [])),
                json.dumps(memory.get("topics",   [])),
                memory.get("summary", ""),
                memory.get("sensitivity", "public"),
                sensitivity_reason,
                memory.get("extraction_method", "local"),
                event_timestamp,
                now,
            ),
        )
        return cur.lastrowid  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Read helpers
# ---------------------------------------------------------------------------

def get_all_memories() -> List[Dict[str, Any]]:
    with _mem_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM memories ORDER BY event_timestamp DESC"
        ).fetchall()
    return [_parse_memory(dict(row)) for row in rows]


def search_memories_fts(query: str) -> List[Dict[str, Any]]:
    """FTS5 ranked search. Raises sqlite3.OperationalError on bad query syntax."""
    # Sanitise: wrap each token in double-quotes to prevent FTS5 syntax errors
    safe_query = " OR ".join(f'"{w}"' for w in query.split() if w)
    with _mem_conn() as conn:
        rows = conn.execute(
            """SELECT m.*
               FROM memories m
               JOIN memories_fts f ON m.id = f.rowid
               WHERE memories_fts MATCH ?
               ORDER BY rank""",
            (safe_query,),
        ).fetchall()
    return [_parse_memory(dict(row)) for row in rows]


# ---------------------------------------------------------------------------
# Deletion / lifecycle helpers
# ---------------------------------------------------------------------------

def delete_events_before(iso_timestamp: str) -> tuple[int, int]:
    """
    Delete memories and raw events before the given ISO 8601 timestamp atomically.
    
    Uses ATTACH DATABASE to ensure both deletions are wrapped in a single transaction.
    If either deletion fails, both are rolled back to maintain consistency.
    
    Returns: (n_raw_deleted, n_mem_deleted)
    """
    with sqlite3.connect(MEMORIES_DB) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(f"ATTACH DATABASE '{RAW_EVENTS_DB}' AS raw_db")
        
        # Delete from raw_events first
        cur_raw = conn.execute(
            "DELETE FROM raw_db.raw_events WHERE ingested_at < ?", (iso_timestamp,)
        )
        n_raw = cur_raw.rowcount
        
        # Then delete from memories
        cur_mem = conn.execute(
            "DELETE FROM memories WHERE created_at < ?", (iso_timestamp,)
        )
        n_mem = cur_mem.rowcount
        
        # Both succeed or both fail (auto-commit via context manager)
        return (n_raw, n_mem)


def delete_memories_before(iso_timestamp: str) -> int:
    """Delete memories created before the given ISO 8601 timestamp.
    
    DEPRECATED: Use delete_events_before() instead for atomic cross-database deletion.
    """
    with _mem_conn() as conn:
        cur = conn.execute(
            "DELETE FROM memories WHERE created_at < ?", (iso_timestamp,)
        )
        return cur.rowcount


def delete_raw_events_before(iso_timestamp: str) -> int:
    """Delete raw events ingested before the given ISO 8601 timestamp.
    
    DEPRECATED: Use delete_events_before() instead for atomic cross-database deletion.
    """
    with _raw_conn() as conn:
        cur = conn.execute(
            "DELETE FROM raw_events WHERE ingested_at < ?", (iso_timestamp,)
        )
        return cur.rowcount


def wipe_all() -> None:
    """
    Secure wipe: overwrite each database file with zeros before unlinking.
    Note: on SSDs with wear-levelling this is best-effort. For stronger
    guarantees use full-disk encryption (FileVault / LUKS) as the primary
    control; this overwrite provides defence-in-depth.
    """
    for db_path in (RAW_EVENTS_DB, MEMORIES_DB):
        if db_path.exists():
            size = db_path.stat().st_size
            with open(db_path, "wb") as f:
                f.write(b"\x00" * size)
            db_path.unlink()


def get_stats() -> Dict[str, Any]:
    stats: Dict[str, Any] = {"data_dir": str(DATA_DIR)}
    stats["raw_events"] = _count(RAW_EVENTS_DB, "raw_events")
    stats["memories"]   = _count(MEMORIES_DB,   "memories")
    return stats


# ---------------------------------------------------------------------------
# Internal utilities
# ---------------------------------------------------------------------------

def _raw_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(RAW_EVENTS_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _mem_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(MEMORIES_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _parse_memory(row: Dict[str, Any]) -> Dict[str, Any]:
    for field in ("people", "projects", "topics"):
        raw = row.get(field)
        if raw:
            try:
                row[field] = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                row[field] = []
        else:
            row[field] = []
    return row


def _lock_file(path: Path) -> None:
    """Restrict file permissions to owner-only (rw-------)."""
    if path.exists():
        os.chmod(path, 0o600)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _count(db_path: Path, table: str) -> int:
    if not db_path.exists():
        return 0
    with sqlite3.connect(db_path) as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
