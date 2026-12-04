#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# End-to-end demo of the Guardian Integration Gateway.
#
#   ./scripts/demo.sh
#
# Starts a throw-away server instance, exercises sanitisation, encryption,
# auditing and the circuit breaker, then shuts everything down.
# ---------------------------------------------------------------------------
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

PYTHON="${PYTHON:-.venv/bin/python}"
PORT="${PORT:-8000}"
BASE="http://127.0.0.1:${PORT}"
ADMIN_TOKEN="${ADMIN_TOKEN:-dev-admin-token-change-me}"

export ADMIN_TOKEN
export APP_ENV="${APP_ENV:-development}"
export MOCK_AI_DELAY_SECONDS="${MOCK_AI_DELAY_SECONDS:-2}"
export CIRCUIT_RECOVERY_TIMEOUT_SECONDS="${CIRCUIT_RECOVERY_TIMEOUT_SECONDS:-15}"
export DATA_DIR="${DATA_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/guardian-demo.XXXXXX")}"

SERVER_PID=""
cleanup() {
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
sub()  { printf '\033[0;33m-- %s\033[0m\n' "$*"; }

if [[ -n "${NO_COLOR:-}" || "${TERM:-}" == "dumb" ]]; then
  step() { printf '\n== %s ==\n' "$*"; }
  sub()  { printf -- '-- %s\n' "$*"; }
fi

pretty() {
  "${PYTHON}" -c 'import json,sys; print(json.dumps(json.load(sys.stdin), indent=2, ensure_ascii=False))'
}

post_inquiry() {
  local payload="$1"
  curl -sS -o "${DATA_DIR}/response.json" \
    -w "HTTP %{http_code} | round-trip %{time_total}s\n" \
    -X POST "${BASE}/secure-inquiry" \
    -H 'Content-Type: application/json' \
    -d "${payload}"
  pretty < "${DATA_DIR}/response.json"
}

get_admin() {
  curl -sS "${BASE}$1" -H "X-Admin-Token: ${ADMIN_TOKEN}" | pretty
}

post_admin() {
  curl -sS -X POST "${BASE}$1" \
    -H "X-Admin-Token: ${ADMIN_TOKEN}" \
    -H 'Content-Type: application/json' \
    -d "$2" | pretty
}

step "Guardian Integration Gateway - local demo"
echo "Python : $("${PYTHON}" --version 2>&1)"
echo "Data   : ${DATA_DIR}"

sub "Starting API (uvicorn, factory mode)"
"${PYTHON}" -m uvicorn app.main:create_app --factory \
  --host 127.0.0.1 --port "${PORT}" --no-access-log \
  > "${DATA_DIR}/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 100); do
  if curl -sf "${BASE}/health" > /dev/null 2>&1; then
    break
  fi
  sleep 0.15
done

if ! curl -sf "${BASE}/health" > /dev/null 2>&1; then
  echo "Server failed to start. Logs:"
  cat "${DATA_DIR}/server.log"
  exit 1
fi

step "1. Health check"
curl -sS "${BASE}/health" | pretty

step "2. Happy path - PII is redacted before the AI call"
echo "Request message contains an email, a card number and an SSN."
post_inquiry '{"userId":"alice_01","message":"Hi, I am Alice. Email alice.smith@example.com, my card is 4111 1111 1111 1111 and my SSN is 123-45-6789. Can you help?"}'

step "3. Audit database on disk"
sub "Only the redacted message is plaintext; the original is encrypted."
"${PYTHON}" - "${DATA_DIR}/audit_log.json" <<'PY'
import json
import sys

doc = json.load(open(sys.argv[1], encoding="utf-8"))
entry = doc["entries"][-1]
print("redactedMessage  :", entry["redactedMessage"])
print("originalEncrypted:", entry["originalEncrypted"][:76] + "...")
print("originalFingerprint:", entry["originalFingerprint"])
print("prevHash         :", entry["prevHash"][:32] + "...")
print("entryHash        :", entry["entryHash"][:32] + "...")
PY

sub "Grep the raw audit file for the original email"
if grep -q "alice.smith@example.com" "${DATA_DIR}/audit_log.json"; then
  echo "FAIL: plaintext PII found in the audit file"
  exit 1
else
  echo "OK: original email is not present in audit_log.json"
fi

step "4. Inject upstream failures (admin token required)"
post_admin "/admin/mock-ai" '{"mode":"always"}'

step "5. Three consecutive AI failures trip the circuit breaker"
echo "Each failing call still waits for the 2s upstream timeout."
for attempt in 1 2 3; do
  sub "Failure attempt ${attempt}"
  post_inquiry '{"userId":"bob_02","message":"Please summarise this ticket."}'
done

step "6. Circuit is now OPEN - the next call fails fast with 'Service Busy'"
echo "Notice the round-trip time: no 2s wait any more."
post_inquiry '{"userId":"bob_02","message":"Are you there?"}'

sub "Circuit breaker state"
get_admin "/admin/state"

step "7. Recovery - reset the breaker and restore the mock AI"
post_admin "/admin/mock-ai" '{"mode":"never"}'
post_admin "/admin/circuit-breaker/reset" '{}'
sub "Service is healthy again"
post_inquiry '{"userId":"carol_03","message":"Welcome back!"}'

step "8. Audit verification and authorised decryption"
sub "Tamper-evident hash chain"
get_admin "/admin/audit/verify"

sub "Latest audit entry with decrypted original (admin only)"
curl -sS "${BASE}/admin/audit?limit=1&decrypt=true" \
  -H "X-Admin-Token: ${ADMIN_TOKEN}" | pretty

step "Demo complete"
echo "Audit database : ${DATA_DIR}/audit_log.json"
echo "Server log     : ${DATA_DIR}/server.log"
