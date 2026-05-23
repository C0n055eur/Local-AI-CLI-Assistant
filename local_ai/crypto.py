"""
Encryption Helpers
-------------------
Field-level symmetric encryption using Fernet (AES-128-CBC + HMAC-SHA256).

Key custody strategy (evaluated in priority order):
  1. OS system keyring  — most secure; key managed by the host OS keychain daemon
                          (Keychain on macOS, libsecret/GNOME on Linux, DPAPI on Windows).
  2. LOCAL_AI_KEY env   — fallback for headless / CI environments; caller is responsible
                          for setting this from a secrets manager, not hardcoding it.
  3. Ephemeral          — generated fresh each run; issues a loud RuntimeWarning because
                          previously encrypted blobs will be unreadable after restart.
                          Only acceptable for demo/smoke-test use.
"""

import os
import warnings
from cryptography.fernet import Fernet

_SERVICE  = "local-ai-assistant"
_KEY_NAME = "encryption-key"

# Module-level cipher singleton; initialised lazily on first use.
_cipher: "Fernet | None" = None


def encrypt(plaintext: str) -> bytes:
    """Encrypt a UTF-8 string → opaque bytes (Fernet ciphertext)."""
    return _get_cipher().encrypt(plaintext.encode("utf-8"))


def decrypt(ciphertext: bytes) -> str:
    """Decrypt Fernet ciphertext → UTF-8 string."""
    return _get_cipher().decrypt(ciphertext).decode("utf-8")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_cipher() -> Fernet:
    global _cipher
    if _cipher is None:
        _cipher = Fernet(_load_key())
    return _cipher


def _load_key() -> bytes:
    # --- Strategy 1: OS keyring ---
    try:
        import keyring  # optional dependency; graceful fallback if absent

        stored = keyring.get_password(_SERVICE, _KEY_NAME)
        if stored:
            return stored.encode("utf-8")

        # No stored key — generate one and persist it in the keyring
        new_key = Fernet.generate_key()
        keyring.set_password(_SERVICE, _KEY_NAME, new_key.decode("utf-8"))
        return new_key

    except Exception:
        # keyring not installed, no backend, or access denied
        pass

    # --- Strategy 2: environment variable ---
    env_key = os.environ.get("LOCAL_AI_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    # --- Strategy 3: ephemeral (loud warning) ---
    warnings.warn(
        "local-ai: OS keyring is unavailable and LOCAL_AI_KEY is not set. "
        "An ephemeral encryption key has been generated for this session. "
        "Previously encrypted data WILL become unreadable after this process exits. "
        "Configure a system keyring or set LOCAL_AI_KEY to persist encrypted data.",
        RuntimeWarning,
        stacklevel=3,
    )
    return Fernet.generate_key()
