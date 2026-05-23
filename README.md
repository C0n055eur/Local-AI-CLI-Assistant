# local-ai — Privacy-First Local AI CLI Assistant

A lightweight CLI tool that ingests workstation activity events, extracts structured long-term memories, classifies their privacy sensitivity, and routes AI processing to local rule-based extraction or a cloud API — based on explicit user policy — while keeping all raw data encrypted on disk.

---

## Architecture at a glance

```
mock_events.json
      │
      ▼
  ingestion.py        ← validate & normalise (no network)
      │
      ▼
  classifier.py       ← sensitivity tier (local regex, no network)
      │
      ▼
  router.py           ← path = local_ai | cloud_ai  (settings.json gate)
      │
   ┌──┴──────────────┐
   ▼                  ▼
extract_local()  extract_cloud()   ← cloud only if gate clears
   └──────┬───────────┘
          ▼
  crypto.py  →  storage.py
  (encrypt)       ├── raw_events.db   (encrypted blobs)
                  └── memories.db     (structured + FTS5)
                        │
                        ▼
                    search.py  ←  local-ai search "..."
```

---

## Requirements

- Python 3.10+
- (Optional) A system keyring backend for persistent encryption-key storage:
  - macOS: built-in Keychain ✓
  - Linux: `sudo apt install gnome-keyring` or `pip install secretstorage`
  - Windows: built-in Credential Manager ✓

---

## Setup

```bash
# 1. Clone / unzip the project
cd local-ai-assistant

# 2. Create a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate          # macOS / Linux
# .venv\Scripts\activate           # Windows

# 3. Install dependencies and the CLI
pip install -e .
```

> **Headless / CI environments** — if no system keyring is available, set an
> explicit encryption key before running any command:
>
> ```bash
> export LOCAL_AI_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
> ```

---

## Usage

### Ingest events

```bash
local-ai ingest mock_events.json
# or with a custom settings file:
local-ai ingest mock_events.json --settings settings.json
```

Each event is classified, routed, extracted, encrypted (raw), and stored.

### Search memories

```bash
local-ai search "Stripe pricing"
local-ai search "patient heart rate"
local-ai search "marketing roadmap"
```

### List all memories

```bash
local-ai list
```

### Inspect routing decision

```bash
local-ai route "Stripe secret key"
# → cloud_ai_enabled true, but send_secret_data_to_cloud false → local_ai
```

### Storage status

```bash
local-ai status
```

### Wipe data

```bash
# Delete events from the last 2 hours
local-ai wipe --hours 2

# Full wipe (asks for confirmation)
local-ai wipe --all
```

---

## Configuration — settings.json

| Key | Default | Effect |
|-----|---------|--------|
| `cloud_ai_enabled` | `false` | Master switch for cloud AI |
| `send_personal_data_to_cloud` | `false` | Allow PERSONAL events to use cloud extractor |
| `send_confidential_data_to_cloud` | `false` | Allow CONFIDENTIAL events to use cloud extractor |
| `send_secret_data_to_cloud` | `false` | Allow SECRET events to use cloud extractor |

With the shipped `settings.json` (`cloud_ai_enabled: true`, all sensitivity gates `false`), only **PUBLIC** events use the cloud extractor. All others are processed locally.

---

## Data locations

| Path | Contents | Permissions |
|------|----------|-------------|
| `~/.local-ai/` | Data directory | `700` (owner only) |
| `~/.local-ai/raw_events.db` | Encrypted raw event blobs | `600` |
| `~/.local-ai/memories.db` | Structured memories + FTS5 index | `600` |

---

## Running the test suite

```bash
pip install pytest
pytest tests/ -v
```
