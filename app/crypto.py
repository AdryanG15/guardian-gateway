"""Encryption-at-rest helpers for the audit database.

The original (pre-sanitisation) message is encrypted with Fernet
(AES-128-CBC + HMAC-SHA256) before it ever touches disk.  Only the redacted
message is stored in plaintext.

For a production deployment the key would live in a KMS / secrets manager
instead of a local key file, but the interface stays the same.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)


class AuditCipher:
    """Small wrapper around Fernet with a dev-friendly key bootstrap."""

    def __init__(self, key: Optional[str], key_path: Path) -> None:
        self._key_path = key_path
        raw_key = self._resolve_key(key)
        self._fernet = Fernet(raw_key)
        # Keyed fingerprint: lets us prove integrity without storing a raw
        # SHA-256 of the message (which would allow offline email guessing).
        self._fingerprint_key = hashlib.sha256(
            b"guardian:audit:fingerprint:v1\x00" + raw_key
        ).digest()

    def _resolve_key(self, key: Optional[str]) -> bytes:
        if key:
            candidate = key.strip().encode("ascii", errors="strict")
            try:
                Fernet(candidate)  # validates length / base64
            except (ValueError, TypeError) as exc:
                raise RuntimeError(
                    "AUDIT_ENCRYPTION_KEY is not a valid Fernet key. Generate one with: "
                    'python -c "from cryptography.fernet import Fernet; '
                    'print(Fernet.generate_key().decode())"'
                ) from exc
            return candidate

        # No env key: reuse or create a local key file (development only).
        if self._key_path.exists():
            candidate = self._key_path.read_bytes().strip()
            try:
                Fernet(candidate)
            except (ValueError, TypeError) as exc:
                raise RuntimeError(
                    f"Key file {self._key_path} is corrupt; delete it or set "
                    "AUDIT_ENCRYPTION_KEY explicitly"
                ) from exc
            return candidate

        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        candidate = Fernet.generate_key()
        # Create with 0600 from the start; never world-readable.
        fd = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, candidate)
        finally:
            os.close(fd)
        logger.warning(
            "Generated a local audit encryption key at %s. "
            "Use AUDIT_ENCRYPTION_KEY or a KMS in production.",
            self._key_path,
        )
        return candidate

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError) as exc:
            raise ValueError("Audit record could not be decrypted") from exc

    def fingerprint(self, plaintext: str) -> str:
        """Keyed digest of the original message (safe integrity evidence)."""
        return hmac.new(
            self._fingerprint_key, plaintext.encode("utf-8"), hashlib.sha256
        ).hexdigest()
