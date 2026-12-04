# The Guardian Integration Gateway

[![CI](https://github.com/AdryanG15/guardian-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/AdryanG15/guardian-gateway/actions/workflows/ci.yml)

A secure middleware service that sits between untrusted user input and an AI
provider. It redacts PII **before** the prompt leaves the process, encrypts the
original text at rest for auditing, and wraps the upstream call in a circuit
breaker so a failing provider cannot take the API down.

**Repository:** https://github.com/AdryanG15/guardian-gateway

**Stack:** Python 3.12 / FastAPI · Docker Compose · pytest · no external
services required.

[![Watch the local demo](docs/demo_thumbnail.png)](docs/demo.mp4)

▶ **[Watch the 83-second demo video](docs/demo.mp4)** — real output captured
from the running API (`scripts/demo.sh`).

---

## What it does

1. **`POST /secure-inquiry`** accepts `{ "userId": "string", "message": "string" }`.
2. **Sanitization** replaces emails, credit-card numbers (13–19 digits) and
   SSNs (dashed or bare 9 digits) with `<REDACTED: EMAIL>`,
   `<REDACTED: CREDIT_CARD>` and `<REDACTED: SSN>`.
3. **Mock AI call** simulates a 2-second upstream request and returns a
   `"Generated Answer"`.
4. **Audit log** appends a record to a JSON database: the original message is
   Fernet-encrypted, the redacted message is stored in plaintext, and every
   record is linked with a SHA-256 hash chain.
5. **Circuit breaker** opens after 3 consecutive upstream failures. While open,
   requests return `503` with `"Service Busy"` **instantly** (~2–6 ms) instead
   of waiting for the 2-second timeout. After a cooldown a single half-open
   probe decides whether to close the circuit again.

```
client ──▶ FastAPI ──▶ sanitizer ──▶ circuit breaker ──▶ mock AI (2s)
                │                        │
                │                        └── OPEN after 3 failures → instant 503
                └──▶ encrypted audit DB (JSON + hash chain)
```

---

## Quick start (Docker — recommended)

Prerequisites: Docker Desktop (or Docker Engine + Compose v2).

```bash
cd guardian-gateway
cp .env.example .env

# Generate a real encryption key and paste it into AUDIT_ENCRYPTION_KEY
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Change ADMIN_TOKEN in .env too.
docker compose up --build -d
curl http://localhost:8000/health
```

Open http://localhost:8000/docs for the interactive API documentation.

Stop with `docker compose down`. Audit data lives in the `guardian-data`
volume; delete it with `docker compose down -v`.

## Quick start (local Python)

Python 3.9+ is supported (tested on 3.9.6 locally and 3.12 in Docker).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env          # add a Fernet key + admin token
uvicorn app.main:create_app --factory --reload
```

Or `make install && make run`.

---

## Try it

```bash
curl -s http://localhost:8000/secure-inquiry \
  -H 'Content-Type: application/json' \
  -d '{
        "userId": "alice_01",
        "message": "Email alice.smith@example.com, card 4111 1111 1111 1111, SSN 123-45-6789."
      }' | python3 -m json.tool
```

```json
{
  "requestId": "bfc5a71ec5eb4567926510a74807e5de",
  "userId": "alice_01",
  "sanitizedMessage": "Email <REDACTED: EMAIL>, card <REDACTED: CREDIT_CARD>, SSN <REDACTED: SSN>.",
  "redactions": { "email": 1, "credit_card": 1, "ssn": 1 },
  "answer": "Generated Answer: This is a simulated AI response ...",
  "status": "ok",
  "latencyMs": 2001,
  "circuitState": "CLOSED"
}
```

### Demonstrate the circuit breaker

The admin endpoints require the `X-Admin-Token` header matching `ADMIN_TOKEN`.

```bash
ADMIN="X-Admin-Token: dev-admin-token-change-me"

# 1. Make the mock provider fail every call
curl -s -X POST localhost:8000/admin/mock-ai -H "$ADMIN" \
  -H 'Content-Type: application/json' -d '{"mode":"always"}'

# 2. Send three requests (each waits ~2s and returns 502)
for i in 1 2 3; do
  curl -s -o /dev/null -w "attempt $i: HTTP %{http_code} in %{time_total}s\n" \
    -X POST localhost:8000/secure-inquiry -H 'Content-Type: application/json' \
    -d '{"userId":"bob","message":"status?"}'
done

# 3. Fourth request: circuit OPEN, instant 503 "Service Busy"
curl -s -o /dev/null -w "fallback: HTTP %{http_code} in %{time_total}s\n" \
  -X POST localhost:8000/secure-inquiry -H 'Content-Type: application/json' \
  -d '{"userId":"bob","message":"status?"}'

# 4. Inspect and reset
curl -s localhost:8000/admin/state -H "$ADMIN" | python3 -m json.tool
curl -s -X POST localhost:8000/admin/circuit-breaker/reset -H "$ADMIN" | python3 -m json.tool
```

Expected: attempts 1–3 take ~2.0s, the fallback takes a few milliseconds.

### Inspect the audit trail

```bash
curl -s localhost:8000/admin/audit/verify -H "$ADMIN" | python3 -m json.tool
curl -s "localhost:8000/admin/audit?limit=2&decrypt=true" -H "$ADMIN" | python3 -m json.tool
```

The raw `audit_log.json` contains only the Fernet ciphertext of the original
message. The decryption endpoint is admin-only.

---

## API reference

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/secure-inquiry` | — | Redact → AI call → audit |
| `GET` | `/health` | — | Liveness + circuit state |
| `GET` | `/docs` | — | OpenAPI / Swagger UI |
| `GET` | `/admin/state` | admin | Circuit breaker + mock AI state |
| `POST` | `/admin/mock-ai` | admin | Set failure mode (`never`, `always`, `every_other`, `next_n`) |
| `POST` | `/admin/circuit-breaker/reset` | admin | Force CLOSED |
| `GET` | `/admin/audit` | admin | List audit entries (`decrypt=true` for originals) |
| `GET` | `/admin/audit/verify` | admin | Validate the hash chain |

Status codes:

| Code | Meaning |
|---|---|
| `200` | Success (`status: "ok"`) |
| `422` | Schema validation failure (raw input is never echoed) |
| `502` | Upstream AI failure while the circuit is still closed |
| `503` | Circuit open — instant `"Service Busy"` fallback |
| `401` | Missing/invalid admin token |
| `413` | Body larger than `MAX_BODY_BYTES` |
| `429` | Rate limit exceeded |

---

## Configuration

All settings are environment variables (see `.env.example`).

| Variable | Default | Description |
|---|---|---|
| `APP_ENV` | `development` | `production` enables fail-fast security checks |
| `ADMIN_TOKEN` | dev value | Shared secret for `/admin/*`; must be ≥24 chars in production |
| `AUDIT_ENCRYPTION_KEY` | — | Fernet key; a local `data/audit.key` is generated in dev if unset |
| `DATA_DIR` | `data` | Audit DB + dev key location |
| `CIRCUIT_FAILURE_THRESHOLD` | `3` | Consecutive failures that open the circuit |
| `CIRCUIT_RECOVERY_TIMEOUT_SECONDS` | `15` | Cooldown before the half-open probe |
| `MOCK_AI_DELAY_SECONDS` | `2` | Simulated upstream latency |
| `MOCK_AI_FAILURE_MODE` | `never` | Initial failure mode |
| `ALLOW_MOCK_FAILURE_INJECTION` | `true` | Must be `false` in production |
| `MAX_MESSAGE_LENGTH` | `4000` | Maximum characters in `message` |
| `MAX_BODY_BYTES` | `16384` | Hard request-body cap |
| `RATE_LIMIT_PER_MINUTE` | `120` | Sliding-window limit per client IP |

---

## Security design (summary)

- **Sanitize before egress.** Only the redacted string is passed to the AI
  client. The original is encrypted immediately at the audit step and never
  logged.
- **Unicode-evasion resistant.** NFKC normalization, zero-width/control
  stripping and non-ASCII digit mapping defeat tricks such as
  `4111\u200b1111...` or full-width digits.
- **Ordered redaction.** Emails → cards → SSNs, with lookarounds, so a spaced
  card is never partially consumed by the SSN pattern and redaction is
  idempotent.
- **Encryption at rest.** Fernet (AES-128-CBC + HMAC-SHA256) protects the
  original message; a keyed HMAC fingerprint provides integrity evidence
  without exposing a raw hash of the PII. In production the key belongs in a
  KMS, not a local file.
- **Tamper-evident audit.** Every entry stores `prevHash` and `entryHash`;
  edits, deletions and re-ordering break verification.
- **Fail-fast circuit breaker.** Single half-open probe is guarded by a lock;
  concurrent callers cannot stampede a recovering provider.
- **Defence in depth.** Constant-time admin token comparison, per-IP rate
  limiting, body-size cap, strict Pydantic schemas, security headers,
  PII-free structured logs and validation errors.
- **Fail closed.** If the audit write fails, the request fails rather than
  silently losing the audit record.

Details and residual risks: [`docs/SECURITY.md`](docs/SECURITY.md).
Architecture and state machine: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
AI orchestration log: [`docs/AI_ORCHESTRATION.md`](docs/AI_ORCHESTRATION.md).

---

## Tests

```bash
pytest          # 34 tests
```

Coverage includes:

- sanitizer formats, overlaps, Unicode evasion, idempotency
- circuit breaker threshold, fail-fast path, half-open success/failure, reset
- API happy path, 3-failure fallback + latency assertion (`< 100 ms`), recovery
- encrypted-at-rest audit content, hash-chain tampering/deletion detection
- admin auth, validation, body cap, rate limit, security headers

## Project layout

```
guardian-gateway/
├── app/
│   ├── main.py            # FastAPI app, routes, middleware
│   ├── sanitizer.py       # PII detection/redaction engine
│   ├── circuit_breaker.py # CLOSED / OPEN / HALF_OPEN state machine
│   ├── audit.py           # JSON DB, atomic writes, hash chain
│   ├── crypto.py          # Fernet encryption + key bootstrap
│   ├── ai_client.py       # 2s mock provider with failure injection
│   ├── security.py        # sliding-window rate limiter
│   ├── models.py          # strict request/response schemas
│   ├── config.py          # typed settings + production guardrails
│   └── logging_config.py  # PII-free JSON logs
├── tests/                 # 34 pytest tests
├── scripts/
│   ├── demo.sh            # end-to-end live demo
│   └── render_demo_video.py
├── docs/                  # video, transcript, architecture, security, AI log
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── .env.example
```

## Production notes

This project is deliberately self-contained for the exercise. Before running it
against a real AI provider:

- Put `AUDIT_ENCRYPTION_KEY` in AWS KMS / GCP KMS / Vault; never ship a key file.
- Replace the in-memory rate limiter with Redis if you run multiple replicas.
- Terminate TLS at a proxy and set `APP_ENV=production` (enables HSTS and
  startup guardrails).
- Point `MockAIClient` at the real provider with an explicit connect/read
  timeout, and keep the breaker around it.
- Ship audit logs to append-only storage (e.g. S3 Object Lock) and rotate keys.
- Add authentication/authorization for `/secure-inquiry` (the exercise only
  specifies `userId`; there is no real identity provider).

## AI usage

The instructions require using Cursor, Claude, Gemini or ChatGPT. The build
log, prompts, and the prompt pack used to drive the implementation are in
[`docs/AI_ORCHESTRATION.md`](docs/AI_ORCHESTRATION.md).

## License

MIT — see [LICENSE](LICENSE).
