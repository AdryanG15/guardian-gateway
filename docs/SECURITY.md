# Security notes

## Threat model

| Threat | Control |
|---|---|
| PII leaks to the AI provider | Redaction happens before the call; the AI client only ever receives the sanitized string |
| PII leaks into logs / errors | Structured logs record metadata only; validation errors strip `input`; the original message is never logged |
| PII leaks from the audit DB | Original encrypted with Fernet; only redacted text is plaintext |
| Audit record tampering | SHA-256 hash chain (`prevHash` + `entryHash`), verification endpoint |
| Credential stuffing on admin routes | Constant-time token comparison, per-IP rate limiting |
| Oversized / malformed payloads | `Content-Length` cap (`413`), chunked bodies rejected, strict Pydantic schemas |
| Regex evasion (zero-width, Unicode digits) | NFKC, digit mapping, control/zero-width stripping before matching |
| Provider outage cascading to the API | Circuit breaker opens after 3 failures and fails fast; single half-open probe prevents stampede |
| Slow provider exhausting workers | Async I/O + explicit simulated latency; production should also set connect/read timeouts |
| Response header attacks | `nosniff`, `DENY` framing, no-referrer, CSP on API routes, HSTS in production |
| Secret leakage from source control | `.env` ignored, `.env.example` only, production startup rejects missing/weak secrets |

## Sanitizer details

Order is deliberate: **emails → cards → SSNs**.

1. **Email**: bounded local/domain pattern, supports `+` tags and subdomains.
2. **Card**: 13–19 digits with optional single spaces/dashes. Lookarounds avoid
   matching inside longer runs. Cards are redacted even if Luhn-invalid —
   security over precision.
3. **SSN**: `3-2-4` with optional dash/space, or a bare 9-digit run, with
   digit lookarounds.

Why cards before SSNs: a spaced card (`4111 1111 1111 1111`) contains
substrings that the SSN pattern `\d{3}[- ]?\d{2}[- ]?\d{4}` would otherwise
match (`4111 1111`). Passing cards first consumes the whole number, producing a
single `<REDACTED: CREDIT_CARD>` marker. This is covered by a regression test.

Known limits:

- A 9-digit order number is indistinguishable from a bare SSN and will be
  redacted (security-first choice).
- 13–19 digit non-card identifiers are redacted as cards.
- Names, addresses, phone numbers and narrative PII are out of scope for the
  required three categories.

## Cryptography

- **Fernet**: AES-128-CBC + HMAC-SHA256, random IV per message, authenticated.
- **Keyed fingerprint**: the audit record stores an HMAC-SHA256 of the original
  message (key derived from the Fernet key) instead of a raw SHA-256. This keeps
  integrity evidence without enabling offline guessing of low-entropy PII such
  as email addresses.
- Key sources, in order: `AUDIT_ENCRYPTION_KEY` → `data/audit.key` (created
  with mode `0600` in development) → generated.
- Production startup refuses to boot without an explicit key.
- In production the key should come from KMS/Vault and be rotated with
  re-encryption. The local key file exists only so the exercise runs with zero
  external dependencies.

Note: Fernet is symmetric, so anyone with the key can decrypt the audit DB.
Access to the key must be restricted independently of the data.

## Circuit breaker correctness

- Failure counting is strictly consecutive: any success resets the counter.
- Validation and sanitization failures never count as upstream failures.
- State transitions and the single half-open probe are guarded by an
  `asyncio.Lock`.
- Fallback responses are still audited (`status: "fallback"`).
- `Retry-After` tells clients when a probe may be possible.

## Production hardening checklist

- [ ] `APP_ENV=production` (enables startup guardrails + HSTS)
- [ ] Strong random `ADMIN_TOKEN` (≥24 chars) from a secret manager
- [ ] `AUDIT_ENCRYPTION_KEY` from KMS/Vault
- [ ] TLS termination and network policy
- [ ] `ALLOW_MOCK_FAILURE_INJECTION=false`
- [ ] Replace the mock AI with a real provider that has explicit timeouts
- [ ] Redis-backed rate limiting for multiple replicas
- [ ] Append-only / WORM storage for audit exports
- [ ] Alerting on `circuit_open`, `audit_write_failed`, `429`, `5xx`
- [ ] Authentication in front of `/secure-inquiry` (not part of the exercise)
- [ ] Regular dependency scanning (`pip-audit`) and image scanning

## Residual risks

- The audit verifier cannot detect truncation of the entire log; anchor the
  latest `entryHash` in an external system.
- The mock failure injection is intentionally controllable by an admin token;
  it must be disabled in production.
- In-memory rate limiting is per process.
- `userId` is client-supplied and not authenticated; the exercise does not
  define an identity provider.
