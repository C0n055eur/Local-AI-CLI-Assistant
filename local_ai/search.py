"""
Search Interface
-----------------
Searches extracted memories using SQLite FTS5.

Strategy
  Primary  : FTS5 ranked full-text search (fast, relevance-ordered).
  Fallback : In-memory case-insensitive substring match across all fields
             (used when FTS5 raises a syntax error, e.g. special characters).

The search operates on the memories database only — raw encrypted blobs are
never touched or decrypted during a search.
"""

from typing import Any, Dict, List

from local_ai.storage import get_all_memories, search_memories_fts


def search(query: str) -> List[Dict[str, Any]]:
    """
    Return memories matching *query*, ranked by relevance.
    Falls back to substring search if FTS5 cannot parse the query.
    """
    query = query.strip()
    if not query:
        return []

    try:
        results = search_memories_fts(query)
        if results:
            return results
        # FTS5 returned nothing — try the more permissive fallback
        return _substring_search(query)
    except Exception:
        return _substring_search(query)


def _substring_search(query: str) -> List[Dict[str, Any]]:
    """Case-insensitive substring match across all text fields."""
    q = query.lower()
    results = []
    for mem in get_all_memories():
        haystack = " ".join([
            mem.get("summary", ""),
            " ".join(mem.get("people",   [])),
            " ".join(mem.get("projects", [])),
            " ".join(mem.get("topics",   [])),
        ]).lower()
        if q in haystack:
            results.append(mem)
    return results
