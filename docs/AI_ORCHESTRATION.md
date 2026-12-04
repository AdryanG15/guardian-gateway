# AI orchestration log

The brief explicitly asks how AI was orchestrated to handle **security logic**,
not just to generate boilerplate. This document records the workflow, the
prompts that drove it, the review loops, and which artefacts were verified by
tests rather than trusted blindly.

> **Tooling:** the implementation was produced with an AI coding agent
> (OpenCode) acting as the pair, with the human operator giving the brief and
> approving each step. The same prompt pack below can be pasted into Cursor,
> Claude, or ChatGPT; the workflow is tool-agnostic.

---

## 1. Orchestration strategy

```
Human brief
   │
   ├─▶ Pass 1 — Threat model + task decomposition
   │      (AI lists attack surface, invariants, failure modes)
   │
   ├─▶ Pass 2 — Generate one module at a time
   │      sanitizer → breaker → crypto/audit → API → Docker
   │
   ├─▶ Pass 3 — Adversarial review
   │      "Break this. What evasion, race, or leak did you miss?"
   │
   ├─▶ Pass 4 — Tests as the acceptance gate
   │      every security claim gets a regression test
   │
   └─▶ Pass 5 — Live demo + video
          real API output, measured timings
```

Rules used throughout:

1. **One concern per prompt.** Never ask for "the whole app" in one shot; that
   is how security logic gets shallow.
2. **AI proposes, tests decide.** A generated control is not accepted until a
   test fails without it.
3. **Red-team the AI's own output.** Each module gets a "break this" review
   before it lands.
4. **Secrets never in prompts.** Only example tokens; real keys generated
   locally.

---

## 2. Master prompt (Pass 1)

```text
You are a senior application-security engineer. Build a FastAPI service called
"The Guardian Integration Gateway".

Endpoint: POST /secure-inquiry  body { userId: string, message: string }

Required flow:
1. Sanitise `message` with a robust regex-based sanitizer that replaces emails,
   credit cards (13-19 digits, spaces/dashes allowed) and SSNs (dashed or bare
   9 digits) with <REDACTED: TYPE>.
2. Simulate an external AI call with a 2 second delay returning "Generated Answer".
3. Append to a mock JSON audit DB: original message ENCRYPTED, redacted message
   plaintext.
4. Implement a circuit breaker: after 3 consecutive AI failures, return
   "Service Busy" instantly without waiting for the 2s timeout.
5. Provide a Dockerfile and docker-compose.yml.

Before writing code:
- List the trust boundaries and the invariants that must always hold.
- Enumerate ways an attacker could bypass the sanitizer or leak PII.
- Define what "instant" means and how you will prove it.
- Propose a test matrix.

Then implement module by module. Do not invent extra services.
```

The AI's decomposition produced the module boundaries used in `app/`
(sanitizer, breaker, crypto, audit, API) and the invariant list:

- I1: the original message never reaches the AI client.
- I2: the original message never appears in logs or error responses.
- I3: the original message is never written to disk in plaintext.
- I4: the breaker never calls the upstream while OPEN.
- I5: a failure while HALF_OPEN re-opens immediately.
- I6: redaction is idempotent.

---

## 3. Security-specific prompts and outcomes

### 3.1 Sanitizer hardening

```text
Write a sanitizer for emails, credit cards and SSNs. Then attack your own
implementation:
- What happens with "4111 1111 1111 1111"? Does the SSN regex eat part of it?
- What about zero-width characters between digits?
- Full-width or Arabic-Indic digits?
- A 12-digit or 20-digit run?
- Can the output be re-sanitized without changing it?
- Can a match overlap another match?
Produce a fixed version plus a regression test for every bypass you find.
```

Outcome:

- Ordering changed to **emails → cards → SSNs** after noticing the SSN pattern
  matched `4111 1111` inside a spaced card.
- Added NFKC normalization, zero-width/bidi stripping and a digit translation
  table (Arabic-Indic, Persian, Devanagari, Bengali).
- Digit lookarounds prevent partial matches inside longer runs.
- Idempotency test added.
- Luhn was considered but rejected as a *gate*: invalid card numbers are still
  sensitive, so all 13–19 digit runs are redacted. Security over precision.

### 3.2 Circuit breaker concurrency review

```text
Review this breaker as a concurrency reviewer:
- What happens if 50 requests arrive while OPEN and the cooldown expires?
- Can two half-open probes run at once?
- Does a validation error count as an upstream failure?
- Does a success reset the consecutive counter?
- Is there a race between reading state and recording a failure?
Add the minimal locking needed and test the half-open transition with a fake
clock.
```

Outcome:

- Single `asyncio.Lock` covering transitions and the half-open flag.
- Only one probe admitted; concurrent callers get `CircuitOpenError`
  immediately.
- Failed probe re-opens and restarts the cooldown.
- Fake-clock tests cover threshold, fail-fast, half-open success/failure and
  manual reset.

### 3.3 Audit integrity review

```text
Design the audit store so an attacker with file access cannot silently edit or
delete a record. Keep the original encrypted. Add an authorised read path for
the demo. Then explain what your scheme still cannot detect.
```

Outcome:

- Per-entry `prevHash` + `entryHash` (SHA-256 over canonical JSON).
- Verification endpoint detects edits, deletions and re-ordering.
- Known limitation documented: full truncation needs an external anchor.
- Atomic write (temp file → fsync → rename) to avoid partial files.
- Fernet key bootstrap for local dev; production guardrail rejects a missing
  key.

### 3.4 API / middleware review

```text
Review the HTTP layer for:
- PII reflected in 422 responses
- log injection through userId
- request-body size bypass via chunked encoding
- admin token timing attacks
- per-IP rate limiting
- security headers and request IDs
Then add tests for each.
```

Outcome:

- Validation handler returns only `loc`/`msg`/`type`, never `input`.
- `userId` restricted to `[A-Za-z0-9._@-]`.
- `Content-Length` enforced; chunked POST/PUT/PATCH rejected with `411`.
- Admin token compared with `secrets.compare_digest`.
- Sliding-window limiter, security headers, `X-Request-ID` on every response.
- PII-free JSON logs.

### 3.5 Docker review

```text
Harden the image: non-root user, read-only root filesystem, dropped
capabilities, no-new-privileges, healthcheck, writable data volume only.
```

Outcome: see `Dockerfile` and `docker-compose.yml` (`read_only: true`,
`cap_drop: ALL`, `no-new-privileges`, named volume, healthcheck).

---

## 4. Human/AI division of labour

| Activity | AI | Human |
|---|---|---|
| Threat model draft | ✅ | reviewed |
| Module implementation | ✅ | reviewed per commit |
| Adversarial self-review | ✅ | prompted |
| Test design | ✅ | acceptance criteria |
| Running tests / demo | ✅ | observed |
| Choosing scope & trade-offs | suggested | ✅ decided |
| Recording the final video | rendered from real output | ✅ approved |

---

## 5. Evidence to attach to the submission

Add screenshots or a link to the AI session here before submitting:

- [ ] Screenshot of the master prompt in Cursor/Claude/ChatGPT
- [ ] Screenshot of the "break your own sanitizer" iteration
- [ ] Screenshot of the circuit-breaker concurrency review
- [ ] Terminal output of `pytest` (34 passed)
- [ ] Link to `docs/demo.mp4`

Suggested caption: *“AI used to draft the threat model and modules; every
security claim is enforced by an automated regression test, and the live demo
shows the measured 2 s → 6 ms fallback.”*

---

## 6. Reproducing this workflow

1. Paste the master prompt into your AI tool of choice.
2. Reject any answer that skips the invariant list or the test matrix.
3. Send sections 3.1–3.5 one at a time as follow-ups.
4. Keep a diff after each pass; require a test for every remediation.
5. Run `pytest` and `./scripts/demo.sh` as the final gate.
