from __future__ import annotations

import json
import time
from pathlib import Path
from typing import AsyncIterator

import httpx
import pytest

from app.config import Settings
from app.main import create_app

ADMIN_TOKEN = "test-admin-token-12345"
ADMIN_HEADERS = {"X-Admin-Token": ADMIN_TOKEN}

PII_MESSAGE = (
    "Hi, I'm Alice. Email alice.smith@example.com, my card is "
    "4111 1111 1111 1111 and my SSN is 123-45-6789."
)


def build_settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        data_dir=tmp_path,
        admin_token=ADMIN_TOKEN,
        mock_ai_delay_seconds=0.2,
        circuit_recovery_timeout_seconds=60,
        rate_limit_per_minute=10_000,
        log_level="WARNING",
    )
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return build_settings(tmp_path)


@pytest.fixture
async def client(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        yield http


async def test_success_path_redacts_before_ai_and_audits(
    client: httpx.AsyncClient, settings: Settings
) -> None:
    response = await client.post(
        "/secure-inquiry", json={"userId": "user_1", "message": PII_MESSAGE}
    )
    assert response.status_code == 200
    body = response.json()

    assert body["status"] == "ok"
    assert body["answer"].startswith("Generated Answer")
    assert "<REDACTED: EMAIL>" in body["sanitizedMessage"]
    assert "<REDACTED: CREDIT_CARD>" in body["sanitizedMessage"]
    assert "<REDACTED: SSN>" in body["sanitizedMessage"]
    assert "alice.smith@example.com" not in body["sanitizedMessage"]
    assert "4111" not in body["sanitizedMessage"]
    assert body["redactions"] == {"email": 1, "credit_card": 1, "ssn": 1}
    assert body["circuitState"] == "CLOSED"
    assert body["latencyMs"] >= 150

    raw_audit = settings.audit_log_path.read_text()
    assert "alice.smith@example.com" not in raw_audit
    assert "4111 1111 1111 1111" not in raw_audit
    assert "<REDACTED: EMAIL>" in raw_audit

    document = json.loads(raw_audit)
    assert len(document["entries"]) == 1
    entry = document["entries"][0]
    assert entry["userId"] == "user_1"
    assert entry["originalEncrypted"].startswith("gAAAA")
    assert entry["status"] == "ok"

    audit_response = await client.get(
        "/admin/audit?decrypt=true", headers=ADMIN_HEADERS
    )
    assert audit_response.status_code == 200
    entries = audit_response.json()["entries"]
    assert entries[0]["originalMessage"] == PII_MESSAGE

    verify = await client.get("/admin/audit/verify", headers=ADMIN_HEADERS)
    assert verify.json()["valid"] is True


async def test_circuit_opens_and_fourth_call_is_instant(
    client: httpx.AsyncClient,
) -> None:
    configure = await client.post(
        "/admin/mock-ai", json={"mode": "always"}, headers=ADMIN_HEADERS
    )
    assert configure.status_code == 200

    payload = {"userId": "user_2", "message": "hello 123-45-6789"}

    for _ in range(3):
        response = await client.post("/secure-inquiry", json=payload)
        assert response.status_code == 502
        assert response.json()["status"] == "upstream_error"
        assert response.json()["answer"] == "Service Busy"

    state = await client.get("/admin/state", headers=ADMIN_HEADERS)
    circuit = state.json()["circuitBreaker"]
    assert circuit["state"] == "OPEN"
    assert circuit["consecutiveFailures"] == 3

    started = time.perf_counter()
    fallback = await client.post("/secure-inquiry", json=payload)
    elapsed = time.perf_counter() - started

    assert fallback.status_code == 503
    assert fallback.json()["status"] == "fallback"
    assert fallback.json()["answer"] == "Service Busy"
    assert fallback.json()["circuitState"] == "OPEN"
    assert "Retry-After" in fallback.headers
    # The mock upstream takes 200 ms; the fallback must not wait for it.
    assert elapsed < 0.1

    # Fallback requests are audited too.
    audit = await client.get("/admin/audit", headers=ADMIN_HEADERS)
    entries = audit.json()["entries"]
    assert entries[0]["status"] == "fallback"
    assert entries[0]["redactedMessage"] == "hello <REDACTED: SSN>"


async def test_manual_reset_restores_service(client: httpx.AsyncClient) -> None:
    await client.post("/admin/mock-ai", json={"mode": "always"}, headers=ADMIN_HEADERS)
    for _ in range(3):
        await client.post(
            "/secure-inquiry", json={"userId": "u", "message": "hi"}
        )

    reset = await client.post("/admin/circuit-breaker/reset", headers=ADMIN_HEADERS)
    assert reset.status_code == 200
    assert reset.json()["circuitBreaker"]["state"] == "CLOSED"

    await client.post("/admin/mock-ai", json={"mode": "never"}, headers=ADMIN_HEADERS)
    recovered = await client.post(
        "/secure-inquiry", json={"userId": "u", "message": "hi again"}
    )
    assert recovered.status_code == 200
    assert recovered.json()["status"] == "ok"


async def test_circuit_half_open_recovers_after_timeout(tmp_path: Path) -> None:
    settings = build_settings(
        tmp_path,
        mock_ai_delay_seconds=0.01,
        circuit_recovery_timeout_seconds=0.2,
    )
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        await http.post(
            "/admin/mock-ai", json={"mode": "always"}, headers=ADMIN_HEADERS
        )
        for _ in range(3):
            await http.post("/secure-inquiry", json={"userId": "u", "message": "x"})

        await http.post(
            "/admin/mock-ai", json={"mode": "never"}, headers=ADMIN_HEADERS
        )
        import asyncio

        await asyncio.sleep(0.25)

        probe = await http.post(
            "/secure-inquiry", json={"userId": "u", "message": "recover"}
        )
        assert probe.status_code == 200
        assert probe.json()["status"] == "ok"

        state = await http.get("/admin/state", headers=ADMIN_HEADERS)
        assert state.json()["circuitBreaker"]["state"] == "CLOSED"


async def test_validation_rejects_bad_payloads(client: httpx.AsyncClient) -> None:
    missing = await client.post("/secure-inquiry", json={"userId": "u"})
    assert missing.status_code == 422

    extra = await client.post(
        "/secure-inquiry",
        json={"userId": "u", "message": "hi", "admin": True},
    )
    assert extra.status_code == 422
    assert "admin" not in extra.json()

    bad_user = await client.post(
        "/secure-inquiry", json={"userId": "bad user", "message": "hi"}
    )
    assert bad_user.status_code == 422

    too_long = await client.post(
        "/secure-inquiry", json={"userId": "u", "message": "a" * 4001}
    )
    assert too_long.status_code == 422


async def test_oversized_body_rejected_before_parsing(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/secure-inquiry", json={"userId": "u", "message": "a" * 20_000}
    )
    assert response.status_code == 413


async def test_admin_requires_valid_token(client: httpx.AsyncClient) -> None:
    missing = await client.get("/admin/state")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "X-Admin-Token"

    wrong = await client.get("/admin/state", headers={"X-Admin-Token": "nope"})
    assert wrong.status_code == 401

    correct = await client.get("/admin/state", headers=ADMIN_HEADERS)
    assert correct.status_code == 200
    assert correct.json()["failureInjectionEnabled"] is True


async def test_failure_injection_can_be_disabled(tmp_path: Path) -> None:
    settings = build_settings(tmp_path, allow_mock_failure_injection=False)
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        response = await http.post(
            "/admin/mock-ai", json={"mode": "always"}, headers=ADMIN_HEADERS
        )
        assert response.status_code == 403


async def test_security_headers_and_request_id(client: httpx.AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert "content-security-policy" in response.headers
    assert response.headers["x-request-id"]


async def test_audit_tampering_detected_by_admin_api(
    client: httpx.AsyncClient, settings: Settings
) -> None:
    await client.post(
        "/secure-inquiry", json={"userId": "u", "message": "email a@b.com"}
    )
    document = json.loads(settings.audit_log_path.read_text())
    document["entries"][0]["redactedMessage"] = "no redaction here"
    settings.audit_log_path.write_text(json.dumps(document))

    verify = await client.get("/admin/audit/verify", headers=ADMIN_HEADERS)
    assert verify.status_code == 200
    assert verify.json()["valid"] is False
    assert verify.json()["brokenAt"] == 0


async def test_rate_limit(tmp_path: Path) -> None:
    settings = build_settings(tmp_path, rate_limit_per_minute=2)
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        assert (await http.get("/health")).status_code == 200
        assert (await http.get("/health")).status_code == 200
        limited = await http.get("/health")
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "60"


async def test_pii_not_echoed_in_validation_errors(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/secure-inquiry",
        json={
            "userId": "u",
            "message": "a@b.com",
            "extra": "alice.smith@example.com 4111 1111 1111 1111",
        },
    )
    assert response.status_code == 422
    assert "alice.smith@example.com" not in response.text
