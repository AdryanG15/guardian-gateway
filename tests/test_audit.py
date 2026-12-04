from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.audit import AuditStore
from app.crypto import AuditCipher


@pytest.fixture
def store(tmp_path: Path) -> AuditStore:
    cipher = AuditCipher(None, tmp_path / "audit.key")
    return AuditStore(tmp_path / "audit.json", cipher)


async def _record(store: AuditStore, index: int = 0) -> dict:
    return await store.record(
        request_id=f"req-{index}",
        user_id="user_1",
        original_message=f"secret alice{index}@example.com 4111 1111 1111 1111",
        redacted_message="secret <REDACTED: EMAIL> <REDACTED: CREDIT_CARD>",
        redactions={"email": 1, "credit_card": 1},
        status="ok",
        http_status=200,
        answer="Generated Answer",
        latency_ms=2001,
        circuit_state="CLOSED",
    )


async def test_original_is_encrypted_at_rest(store: AuditStore) -> None:
    entry = await _record(store)
    raw = store.path.read_text()

    assert "alice0@example.com" not in raw
    assert "4111 1111 1111 1111" not in raw
    assert entry["originalEncrypted"].startswith("gAAAA")
    assert entry["redactedMessage"] == "secret <REDACTED: EMAIL> <REDACTED: CREDIT_CARD>"

    decrypted = store._cipher.decrypt(entry["originalEncrypted"])
    assert decrypted == "secret alice0@example.com 4111 1111 1111 1111"


async def test_hash_chain_links_entries(store: AuditStore) -> None:
    first = await _record(store, 0)
    second = await _record(store, 1)

    assert first["prevHash"] == "0" * 64
    assert second["prevHash"] == first["entryHash"]

    verification = await store.verify_chain()
    assert verification["valid"] is True
    assert verification["entries"] == 2


async def test_tampering_is_detected(store: AuditStore) -> None:
    await _record(store, 0)
    await _record(store, 1)

    document = json.loads(store.path.read_text())
    document["entries"][0]["redactedMessage"] = "tampered"
    store.path.write_text(json.dumps(document))

    verification = await store.verify_chain()
    assert verification["valid"] is False
    assert verification["brokenAt"] == 0


async def test_deletion_is_detected(store: AuditStore) -> None:
    await _record(store, 0)
    await _record(store, 1)
    await _record(store, 2)

    document = json.loads(store.path.read_text())
    del document["entries"][1]
    store.path.write_text(json.dumps(document))

    verification = await store.verify_chain()
    assert verification["valid"] is False


async def test_list_entries_newest_first_and_decrypt(store: AuditStore) -> None:
    await _record(store, 0)
    await _record(store, 1)

    page = await store.list_entries(limit=10, include_original=True)
    assert page["total"] == 2
    assert page["entries"][0]["requestId"] == "req-1"
    assert page["entries"][0]["originalMessage"].startswith("secret alice1@example.com")
