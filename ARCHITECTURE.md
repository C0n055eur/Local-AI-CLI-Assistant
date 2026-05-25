# Architecture & Design Note

## 1. Data Separation & Isolation

### Two physically separate databases

Raw events and extracted memories live in **different SQLite files**:

| Store | File | Contents |
|-------|------|----------|
| Raw events | `raw_events.db` | Encrypted Fernet blobs of original content |
| Structured memories | `memories.db` | Distilled summaries, people, projects, topics + FTS5 index |

**Why this matters:**

Raw event content is *untrusted input* — it may contain credentials, PII, or adversarial prompt-injection text. Extracted memories are a *sanitised, structured projection* of that raw signal. Separating them enforces a clear trust boundary:

- The **search path** (`memories.db` only) never touches or decrypts raw blobs. A memory search cannot accidentally surface a raw Stripe key.
- A **targeted deletion** ("forget the last 2 hours") can be executed independently on each store, with no risk of orphaned cross-references causing partial data leakage.
- **Principle of least privilege**: a future read-only search daemon can be granted access to `memories.db` only, with no file-system path to `raw_events.db`.
- **Key rotation** can decrypt and re-encrypt `raw_events.db` while `memories.db` (plaintext structured summaries) remains unaffected.

**Tradeoffs with separate databases:**

- Cannot link between two databases. So, it gets complex if we want to update/delete a record.
- Two connections need to be built for ingestion.
- Complex to wrap write actions in a transaction involving both the database. SQLite specifically allows multi-database transactions using ATTACH DATABASE

### Pipeline gate ordering

Classification and routing **always run before** any data is written to disk or transmitted to a network endpoint. The pipeline executes in this strict order:

```
ingest → classify (local) → route (local) → extract (local or cloud) → encrypt → store
```

No bytes leave the process boundary before a routing verdict is issued and the sensitivity classification is pinned to the event record.

---

## 2. Storage Rationale

**SQLite was chosen over alternatives for the following reasons:**

### Why not a key-value store (LMDB, RocksDB)?
Key-value stores lack a query layer. Range deletions ("everything before timestamp T") require iterating all keys. SQLite gives us indexed range deletes, FTS5, and atomic transactions out of the box.

### Why not PostgreSQL / MongoDB / DuckDB?
Both require either a server daemon or significant install footprint. A local CLI assistant must start instantly and impose zero operational burden on the developer's workstation.

### Why SQLite specifically?
- **Zero-install**: ships with Python's standard library; no additional services.
- **File-level portability**: both databases can be backed up, moved, or wiped with standard file operations.
- **FTS5 extension**: built into SQLite on all major OS distributions; gives us relevance-ranked full-text search at no extra dependency cost.
- **WAL mode** (available if needed): allows concurrent readers without blocking writes — important if a future background daemon ingests while the user searches.
- **Granular file permissions**: each `.db` file can be `chmod 600` independently, giving OS-level access control that is not possible with a shared server.

### Schema design for pruning

Both tables use ISO 8601 timestamp columns (`ingested_at`, `created_at`) with indexes, specifically to support efficient range deletions:

```sql
DELETE FROM memories WHERE created_at < '2026-05-19T10:00:00+00:00';
```

This runs in O(log n) via the index, never a full scan.

**Limitations:**

- Only one write transaction at a time.
- Not suitable for high-concurrency scenarios with multiple simultaneous writes.
- Performance can degrade with very large databases.
- Concurrent read access is blocked during write operations without WAL mode. 

---

## 3. Local Encryption & Key Custody

### Encryption algorithm

All raw event content is encrypted with **Fernet** (`cryptography` library):
- AES-128-CBC with PKCS7 padding
- HMAC-SHA256 authentication tag
- Random IV per ciphertext — identical plaintexts produce different ciphertexts

Memories are stored in plaintext because they are already distilled, summarised, and stripped of raw credentials. The trade-off: faster search, no decryption overhead, and the understanding that summaries should not reproduce verbatim secrets. The extractor's prompts and local rules are designed to summarise rather than echo.

### Key custody strategy (priority order)

```
local_ai/crypto.py → _load_key()
  │
  ├─ 1. OS system keyring (keyring library)
  │       macOS   → Keychain (hardware-backed on Apple Silicon)
  │       Linux   → libsecret / GNOME Keyring / KWallet
  │       Windows → Windows Credential Manager (DPAPI-backed)
  │
  ├─ 2. LOCAL_AI_KEY environment variable
  │       Suitable for: CI/CD, Docker, headless servers.
  │       Operator is responsible for sourcing this from Vault / AWS Secrets Manager / etc.
  │       Must never be hardcoded or committed to source control.
  │
  └─ 3. Ephemeral key (loud RuntimeWarning)
          Generated fresh each process start.
          Previously encrypted blobs become permanently unreadable.
          Acceptable only for smoke tests / demos.
```

### Why not derive the key from a user password?

Password-based key derivation (PBKDF2, Argon2) requires a UX prompt on every CLI invocation, which is disruptive for a background process. The OS keyring is superior: it leverages the user's existing login session for authentication, integrates with hardware secure enclaves on modern hardware, and provides the same security with zero friction.

### What we deliberately do NOT do

- Store the key in a dotfile (e.g., `~/.local-ai/key`) — readable by any process running as the same user.
- Derive the key from the hostname or machine UUID — trivially reproducible by an attacker with access to the disk.
- Hardcode a default key — defeats the entire purpose of encryption.

**Limitations of OS keyring:**

- It is different in different OS systems, so it requires libraries like keyring in Python to be cross platform compatible.
- It requires user login through GUI to access the key which is not ideal for a background process system.
- It is still susceptible to advanced threats like malware running under the same user session which can access keyring entries.


---

## 4. Data Lifecycle & Deletion

### Time-window deletion

```bash
local-ai wipe --hours 2
```

Translates to two indexed DELETE statements:

```sql
DELETE FROM raw_events WHERE ingested_at < '<now - 2h>';
DELETE FROM memories    WHERE created_at  < '<now - 2h>';
```

FTS5 is kept consistent automatically via the `memories_ad` trigger (an `'delete'` special insert that removes the row from the inverted index).

### Full wipe

```bash
local-ai wipe --all
```

1. Overwrite each `.db` file with null bytes (`\x00 * file_size`) before `unlink()`.
2. This provides best-effort data destruction on traditional HDDs.
3. On SSDs with wear-levelling, the overwrite may not reach the original physical sectors. The correct primary control for SSDs is **full-disk encryption** (FileVault on macOS, LUKS on Linux, BitLocker on Windows), where wiping is achieved by discarding the volume encryption key. Our file-level overwrite is defence-in-depth on top of FDE.

### Future: per-person or per-project deletion

The schema stores `raw_event_id` in memories, linking the two stores. A targeted deletion such as "forget everything about Rahul" can be implemented as:

```sql
DELETE FROM memories WHERE people LIKE '%Rahul%';
-- Then clean up orphaned raw events:
DELETE FROM raw_events WHERE id NOT IN (SELECT raw_event_id FROM memories);
```

The JSON array columns (`people`, `projects`, `topics`) make this practical without a separate normalisation table.
