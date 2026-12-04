# Architecture

## Request flow

```
                        ┌──────────────────────────────────────────────┐
POST /secure-inquiry ──▶│ 1. request_guard middleware                  │
{userId, message}       │    request-id · body cap · rate limit        │
                        │    security headers · JSON access log        │
                        └──────────────────┬───────────────────────────┘
                                           │
                        ┌──────────────────▼───────────────────────────┐
                        │ 2. Pydantic validation                       │
                        │    userId pattern/length, message 1..4000,   │
                        │    no extra fields, no raw input echoed      │
                        └──────────────────┬───────────────────────────┘
                                           │
                        ┌──────────────────▼───────────────────────────┐
                        │ 3. Sanitizer (before any egress)             │
                        │    NFKC + digit mapping + zero-width strip   │
                        │    EMAIL → CREDIT_CARD → SSN                 │
                        └──────────────────┬───────────────────────────┘
                                           │ redacted text only
                        ┌──────────────────▼───────────────────────────┐
                        │ 4. Circuit breaker                           │
                        │    CLOSED ──failure×3──▶ OPEN ──timeout──▶   │
                        │      ▲                    │        HALF_OPEN│
                        │      └────success─────────┴────probe────────┘ │
                        └──────────────────┬───────────────────────────┘
                                ┌──────────┴───────────┐
                                │                      │
                        ┌───────▼────────┐   ┌─────────▼───────────┐
                        │ Mock AI (2 s)  │   │ Instant fallback    │
                        │ Generated      │   │ 503 "Service Busy"  │
                        │ Answer         │   │ (no upstream wait)  │
                        └───────┬────────┘   └─────────┬───────────┘
                                └──────────┬───────────┘
                                           │
                        ┌──────────────────▼───────────────────────────┐
                        │ 5. Audit store (fail closed)                 │
                        │    original → Fernet ciphertext              │
                        │    redacted → plaintext                      │
                        │    prevHash + entryHash (SHA-256 chain)      │
                        │    atomic temp-file + fsync + rename         │
                        └──────────────────┬───────────────────────────┘
                                           │
                                    JSON response
```

## Circuit breaker state machine

```
             failures >= threshold
   ┌────────┐ ─────────────────────▶ ┌────────┐
   │ CLOSED │                        │  OPEN  │
   └────────┘ ◀───────────────────── └────────┘
        ▲        probe succeeds           │
        │                                 │ recovery timeout elapsed
        │        ┌────────────┐           │
        └────────│ HALF_OPEN  │ ◀─────────┘
                 └────────────┘
                        │ probe fails
                        ▼
                      OPEN
```

- One `asyncio.Lock` guards the state transition.
- In `HALF_OPEN` only a single probe is admitted; concurrent callers receive
  `CircuitOpenError` immediately.
- A failed probe re-opens the circuit and restarts the cooldown.
- Admin reset forces `CLOSED` for demos/operations.

### Why both 502 and 503?

* Requests that actually reached the (failing) provider return `502` after the
  full 2-second latency. The third failure trips the breaker.
* Once the circuit is `OPEN`, requests never touch the provider and return
  `503` in ~2–6 ms. This makes the latency win observable.

## Audit record

```json
{
  "id": "aud_20261204054821_9c1f...",
  "timestamp": "2026-12-04T05:48:21.241431+00:00",
  "requestId": "...",
  "userId": "alice_01",
  "originalEncrypted": "gAAAAAB...",
  "originalFingerprint": "…",
  "redactedMessage": "Email <REDACTED: EMAIL> ...",
  "redactions": { "email": 1, "credit_card": 1, "ssn": 1 },
  "status": "ok",
  "httpStatus": 200,
  "answer": "Generated Answer ...",
  "latencyMs": 2001,
  "circuitState": "CLOSED",
  "prevHash": "0000...",
  "entryHash": "..."
}
```

`entryHash = SHA256(prevHash + canonical(entry_without_entryHash))`.

Verification walks the chain from the genesis hash and detects:

- modified fields (`entryHash` mismatch)
- deleted entries (`prevHash` mismatch)
- re-ordered entries (`prevHash` mismatch)
- truncation (detected relative to a known-good head hash, e.g. an external
  anchor; the in-app verifier cannot detect a full truncation by itself).

## Concurrency and durability

- Audit writes are serialized by a lazy `asyncio.Lock`.
- Writes go to a temp file in the same directory, are `fsync`ed, then
  atomically renamed. A crash cannot leave a half-written JSON document.
- The mock AI call is fully async; 2 s waits do not block the event loop.
- Rate limiting is per-process and in-memory; swap for Redis with multiple
  replicas.

## Sequence: three failures then instant fallback

```
client          API           breaker          AI            audit
  │  POST #1     │               │              │               │
  │─────────────▶│──sanitize────▶│──call───────▶│ (2s) failure  │
  │◀──502 (2s)───│               │◀─────────────│               │
  │              │               │ failures=1   │               │
  │              │               │              │               │
  │  POST #2/3   │               │              │               │
  │─────────────▶│──────────────▶│─────────────▶│ failure       │
  │◀──502 (2s)───│               │ failures=3 → OPEN            │
  │              │               │              │               │
  │  POST #4     │               │              │               │
  │─────────────▶│──────────────▶│ OPEN         │               │
  │◀──503 (6ms)──│◀──CircuitOpen─│              │               │
  │              │──record fallback────────────────────────────▶│
```
