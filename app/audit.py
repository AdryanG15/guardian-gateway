"""Tamper-evident JSON audit database (mock DB for the exercise).

* The original message is encrypted before being written (see ``crypto.py``).
* The redacted message and metadata are stored in plaintext.
* Every entry is chained: ``entryHash = SHA256(prevHash + canonical(entry))``
  so silent edits, deletions or re-ordering are detectable by
  ``GET /admin/audit/verify``.

Writes are serialised with an ``asyncio.Lock`` and committed atomically
(write temp file, fsync, ``os.replace``) so a crash cannot leave a partial
JSON document behind.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .concurrency import LazyLock
from .crypto import AuditCipher

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


class AuditIntegrityError(Exception):
    """Raised when the on-disk audit log cannot be parsed or verified."""


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


class AuditStore:
    def __init__(self, path: Path, cipher: AuditCipher, max_decrypt_batch: int = 100) -> None:
        self._path = path
        self._cipher = cipher
        self._max_decrypt_batch = max_decrypt_batch
        self._lock = LazyLock()

    @property
    def path(self) -> Path:
        return self._path

    # -- low level ---------------------------------------------------------
    def _read_entries(self) -> List[Dict[str, Any]]:
        if not self._path.exists():
            return []
        try:
            raw = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AuditIntegrityError("Audit log is unreadable") from exc
        if not raw.strip():
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AuditIntegrityError("Audit log is not valid JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise AuditIntegrityError("Audit log has an unexpected shape")
        return data["entries"]

    def _write_entries(self, entries: List[Dict[str, Any]]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "version": 1,
            "updatedAt": datetime.now(timezone.utc).isoformat(),
            "entries": entries,
        }
        payload = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._path.parent), prefix=".audit-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._path)
            # Best-effort directory fsync so the rename itself is durable.
            try:
                dir_fd = os.open(str(self._path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    # -- public API --------------------------------------------------------
    async def record(
        self,
        *,
        request_id: str,
        user_id: str,
        original_message: str,
        redacted_message: str,
        redactions: Dict[str, int],
        status: str,
        http_status: int,
        answer: str,
        latency_ms: int,
        circuit_state: str,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "id": f"aud_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_"
            + uuid.uuid4().hex[:12],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "requestId": request_id,
            "userId": user_id,
            "originalEncrypted": self._cipher.encrypt(original_message),
            "originalFingerprint": self._cipher.fingerprint(original_message),
            "redactedMessage": redacted_message,
            "redactions": redactions,
            "status": status,
            "httpStatus": http_status,
            "answer": answer,
            "latencyMs": latency_ms,
            "circuitState": circuit_state,
        }

        async with self._lock:
            entries = self._read_entries()
            prev_hash = entries[-1].get("entryHash", GENESIS_HASH) if entries else GENESIS_HASH

            chained = dict(entry)
            chained["prevHash"] = prev_hash
            entry_hash = hashlib.sha256(prev_hash.encode("ascii") + _canonical(chained)).hexdigest()
            chained["entryHash"] = entry_hash

            entries.append(chained)
            self._write_entries(entries)

        logger.info(
            "audit_write id=%s request_id=%s status=%s redactions=%s",
            chained["id"],
            request_id,
            status,
            redactions,
        )
        return chained

    async def list_entries(
        self,
        limit: int = 20,
        offset: int = 0,
        include_original: bool = False,
    ) -> Dict[str, Any]:
        async with self._lock:
            entries = self._read_entries()

        total = len(entries)
        page = list(reversed(entries))[offset : offset + limit]
        if include_original:
            page = page[: self._max_decrypt_batch]
            decrypted = []
            for item in page:
                enriched = dict(item)
                try:
                    enriched["originalMessage"] = self._cipher.decrypt(
                        enriched["originalEncrypted"]
                    )
                except ValueError:
                    enriched["originalMessage"] = None
                    enriched["decryptionError"] = True
                decrypted.append(enriched)
            page = decrypted

        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "entries": page,
        }

    async def verify_chain(self) -> Dict[str, Any]:
        async with self._lock:
            entries = self._read_entries()

        prev_hash = GENESIS_HASH
        for index, entry in enumerate(entries):
            stored_hash = entry.get("entryHash")
            stored_prev = entry.get("prevHash")

            if stored_prev != prev_hash:
                return {
                    "valid": False,
                    "entries": len(entries),
                    "brokenAt": index,
                    "reason": "prevHash does not match previous entry",
                }

            body = {k: v for k, v in entry.items() if k != "entryHash"}
            expected = hashlib.sha256(
                prev_hash.encode("ascii") + _canonical(body)
            ).hexdigest()
            if stored_hash != expected:
                return {
                    "valid": False,
                    "entries": len(entries),
                    "brokenAt": index,
                    "reason": "entryHash mismatch (record was modified)",
                }
            prev_hash = stored_hash

        return {"valid": True, "entries": len(entries), "brokenAt": None, "reason": None}

    async def latest_id(self) -> Optional[str]:
        async with self._lock:
            entries = self._read_entries()
        return entries[-1]["id"] if entries else None
