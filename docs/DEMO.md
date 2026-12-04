# Demo recording guide

The repository ships `docs/demo.mp4` (83 s, 1280×720), rendered from the **real
terminal output** of `scripts/demo.sh` against the running API. The transcript
used to render it is committed as `docs/demo_transcript.txt`.

## Reproduce the recorded demo

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -r requirements-demo.txt

NO_COLOR=1 TERM=dumb ./scripts/demo.sh | tee docs/demo_transcript.txt
python scripts/render_demo_video.py
```

That regenerates `docs/demo.mp4` from scratch in about one minute.

## Record your own screen (optional, recommended for submission)

If the reviewer expects a screen capture with your voice:

1. Install OBS Studio or use macOS QuickTime (`File → New Screen Recording`).
2. Record a 1280×720 region with the terminal at a readable font size
   (14–16 pt).
3. Run `./scripts/demo.sh` once before recording so dependencies are warm.
4. Start recording, then run `./scripts/demo.sh`.
5. Upload to YouTube (unlisted) or keep the MP4 under ~50 MB in the repo.

QuickTime stop: `Cmd + Ctrl + Esc`. Trim the first/last seconds.

## Narration script (≈80 s)

| Time | Scene | Say |
|---|---|---|
| 0:00 | Title | “This is the Guardian Integration Gateway: PII redaction, encrypted auditing, and a circuit breaker in front of an AI provider.” |
| 0:06 | Health | “The service is up. The API docs are at /docs.” |
| 0:12 | Happy path | “I send an email, a credit-card number and an SSN. The response shows all three redacted before the mock AI ever sees them.” |
| 0:30 | Audit DB | “On disk, the redacted message is plaintext but the original is Fernet ciphertext. Grepping the audit file finds no PII.” |
| 0:40 | 3 failures | “Now I make the provider fail. Each of the first three calls waits the full two seconds and returns 502; the third trips the breaker.” |
| 0:55 | Instant fallback | “The fourth call returns ‘Service Busy’ in about six milliseconds — the breaker never touches the provider.” |
| 1:05 | Recovery | “Switching the provider back and resetting the breaker restores normal service.” |
| 1:12 | Audit verify | “The hash chain verifies, and an authorised admin can decrypt the original for investigation.” |

## Key numbers to show on screen

- Upstream call: **~2,000 ms**
- Open-circuit fallback: **~2–6 ms**
- Circuit threshold: **3 consecutive failures**
- Tests: **34 passing**
- Audit record: **Fernet ciphertext + SHA-256 hash chain**
