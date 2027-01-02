#!/usr/bin/env bash
set -euo pipefail

# Some hosts (Windows + Git Bash) have `python3` resolve to the Microsoft Store
# stub which exits non-zero without running. Prefer an explicit PYTHON override,
# otherwise pick the first interpreter that actually executes a one-liner.
if [[ -z "${PYTHON:-}" ]]; then
  for candidate in python3 python; do
    if "${candidate}" -c 'import sys; sys.exit(0)' >/dev/null 2>&1; then
      PYTHON="${candidate}"
      break
    fi
  done
fi
: "${PYTHON:?could not find a working python interpreter (set PYTHON=/path/to/python)}"

IMAGE="${IMAGE:?IMAGE is required}"
CONTAINER_NAME="${CONTAINER_NAME:-ovumcy-sync-community-runtime-smoke}"
HOST_PORT="${HOST_PORT:-18080}"
BASE_URL="${BASE_URL:-http://127.0.0.1:${HOST_PORT}}"
VOLUME_NAME="${CONTAINER_NAME}-data-$(date +%s)"
LOGIN="selftest-$(date +%s)@example.com"
PASSWORD="correct horse battery staple"
METRICS_ENABLED="${METRICS_ENABLED:-true}"
# Generated per run, like FIELD_ENCRYPTION_KEY below: a fixed default in a
# public script is a bearer token anyone can read.
METRICS_BEARER_TOKEN="${METRICS_BEARER_TOKEN:-$("$PYTHON" -c 'import secrets; print(secrets.token_hex(32))')}"
# Field-encryption key gates the TOTP 2FA surface. Set it so the smoke exercises
# /auth/totp/* instead of the key-absent 503 path; this also guards against the
# "2FA silently unavailable because the key never reached the container" deploy
# drift. Ephemeral test value only — never a real key.
# Generated per run: startup refuses a repeating-pattern key.
FIELD_ENCRYPTION_KEY="${FIELD_ENCRYPTION_KEY:-$("$PYTHON" -c 'import secrets; print(secrets.token_hex(32))')}"

cleanup() {
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  docker volume rm -f "${VOLUME_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker volume create "${VOLUME_NAME}" >/dev/null
# The same confinement docker-compose.yml applies, so the smoke proves the app
# runs under it.
HARDEN=(--read-only --tmpfs /tmp:size=64m --cap-drop ALL --security-opt no-new-privileges:true)
docker run --rm "${HARDEN[@]}" -v "${VOLUME_NAME}:/data" "${IMAGE}" migrate
# One client address drives every credential flow below, past the default
# credential budget of 5 per 15 minutes; the smoke checks behavior, not limits.
docker run -d --rm --name "${CONTAINER_NAME}" "${HARDEN[@]}" \
  -e "AUTH_RATE_LIMIT_COUNT=100" \
  -e "METRICS_ENABLED=${METRICS_ENABLED}" \
  -e "METRICS_BEARER_TOKEN=${METRICS_BEARER_TOKEN}" \
  -e "FIELD_ENCRYPTION_KEY=${FIELD_ENCRYPTION_KEY}" \
  -p "${HOST_PORT}:8080" \
  -v "${VOLUME_NAME}:/data" \
  "${IMAGE}" serve >/dev/null

# Readiness, not liveness, is the signal to wait on: /healthz answers from a
# constant, so it comes up with the HTTP loop and proves nothing about the
# server being able to serve. /readyz reaches the store and re-runs the
# applied-migration name-set comparison, and is what the container HEALTHCHECK
# probes -- so a container that answers it is genuinely serviceable, and every
# request below runs against a server that has proven it can reach its data.
#
# Both failure modes are retried (a server can be mid-boot either way), but
# they are reported apart: a booted-but-unready server is a different fault
# from one that never accepted a connection, and the operator chasing a red
# smoke needs to know which. curl writes 000 to %{http_code} when it cannot
# connect at all, so the two are distinguishable without parsing its stderr.
ready_status=''
for _ in $(seq 1 30); do
  ready_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/readyz" || true)"
  if [[ "${ready_status}" == "200" ]]; then
    break
  fi
  sleep 1
done

if [[ "${ready_status}" != "200" ]]; then
  case "${ready_status}" in
    503)
      echo "server is up but never became ready: GET /readyz kept returning 503 (not_ready) -- the store or the applied-migration set is the fault, not the HTTP loop" >&2
      ;;
    000 | '')
      echo "server never accepted a connection on ${BASE_URL}: GET /readyz could not connect" >&2
      ;;
    *)
      echo "expected GET /readyz to return 200, got ${ready_status}" >&2
      ;;
  esac
  docker logs "${CONTAINER_NAME}" >&2 || true
  exit 1
fi

# /healthz is the other half of the contract and is asserted separately: it is
# the pure liveness answer a proxy or uptime check targets, and it must keep
# answering 200 while readiness carries the store-backed signal. Asserting both
# keeps the two deliberately different signals distinguishable here.
health_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/healthz" || true)"
if [[ "${health_status}" != "200" ]]; then
  echo "expected GET /healthz to return 200, got ${health_status}" >&2
  exit 1
fi

metrics_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/metrics")"
if [[ "${metrics_status}" != "401" ]]; then
  echo "expected unauthenticated metrics request to return 401, got ${metrics_status}" >&2
  exit 1
fi

curl -fsS "${BASE_URL}/metrics" \
  -H "Authorization: Bearer ${METRICS_BEARER_TOKEN}" >/dev/null

register_response="$(curl -fsS -X POST "${BASE_URL}/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${PASSWORD}\"}")"

session_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${register_response}")"
if [[ -z "${session_token}" ]]; then
  echo "missing session token from register response" >&2
  exit 1
fi

recovery_code="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["recovery_code"])' <<<"${register_response}")"
if [[ -z "${recovery_code}" ]]; then
  echo "missing recovery_code from register response" >&2
  exit 1
fi

curl -fsS "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${session_token}" >/dev/null

curl -fsS -X POST "${BASE_URL}/sync/devices" \
  -H "Authorization: Bearer ${session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"device-12345","device_label":"CI smoke"}' >/dev/null

curl -fsS -X PUT "${BASE_URL}/sync/recovery-key" \
  -H "Authorization: Bearer ${session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"algorithm":"xchacha20poly1305","kdf":"bip39_seed_hkdf_sha256","mnemonic_word_count":12,"wrap_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","wrapped_master_key_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","phrase_fingerprint_hex":"cccccccccccccccc","current_password":"'"${PASSWORD}"'"}' >/dev/null

curl -fsS "${BASE_URL}/sync/recovery-key" \
  -H "Authorization: Bearer ${session_token}" >/dev/null

blob_payload="$("${PYTHON}" - <<'PY'
import base64, hashlib, json
ciphertext = b"runtime-smoke-ciphertext"
print(json.dumps({
    "schema_version": 1,
    "generation": 1,
    "expected_generation": 0,
    "checksum_sha256": hashlib.sha256(ciphertext).hexdigest(),
    "ciphertext_base64": base64.b64encode(ciphertext).decode("ascii"),
}))
PY
)"

curl -fsS -X PUT "${BASE_URL}/sync/blob" \
  -H "Authorization: Bearer ${session_token}" \
  -H 'Content-Type: application/json' \
  -d "${blob_payload}" >/dev/null

curl -fsS "${BASE_URL}/sync/blob" \
  -H "Authorization: Bearer ${session_token}" >/dev/null

login_response="$(curl -fsS -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${PASSWORD}\"}")"
login_session_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${login_response}")"
if [[ -z "${login_session_token}" ]]; then
  echo "missing session token from login response" >&2
  exit 1
fi

curl -fsS -X DELETE "${BASE_URL}/auth/session" \
  -H "Authorization: Bearer ${login_session_token}" >/dev/null

logout_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${login_session_token}")"
if [[ "${logout_status}" != "401" ]]; then
  echo "expected revoked token to return 401, got ${logout_status}" >&2
  exit 1
fi

# === Phase 1: change-password revokes other sessions ===

device1_response="$(curl -fsS -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${PASSWORD}\"}")"
device1_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${device1_response}")"

device2_response="$(curl -fsS -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${PASSWORD}\"}")"
device2_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${device2_response}")"

if [[ "${device1_token}" == "${device2_token}" ]]; then
  echo "expected distinct session tokens for the two logins" >&2
  exit 1
fi

NEW_PASSWORD="updated runtime smoke password"
change_response="$(curl -fsS -X POST "${BASE_URL}/auth/change-password" \
  -H "Authorization: Bearer ${device1_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"${PASSWORD}\",\"new_password\":\"${NEW_PASSWORD}\"}")"
changed_recovery_code="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin).get("recovery_code") or "")' <<<"${change_response}")"
if [[ -z "${changed_recovery_code}" ]] || [[ "${changed_recovery_code}" == "${recovery_code}" ]]; then
  echo "expected change-password to rotate the recovery code" >&2
  exit 1
fi
register_recovery_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/forgot-password" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"recovery_code\":\"${recovery_code}\"}")"
if [[ "${register_recovery_status}" != "401" ]]; then
  echo "expected the register recovery code to fail after change-password, got ${register_recovery_status}" >&2
  exit 1
fi
recovery_code="${changed_recovery_code}"

curl -fsS "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${device1_token}" >/dev/null

revoked_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${device2_token}")"
if [[ "${revoked_status}" != "401" ]]; then
  echo "expected change-password to revoke other sessions, got ${revoked_status}" >&2
  exit 1
fi

old_login_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${PASSWORD}\"}")"
if [[ "${old_login_status}" != "401" ]]; then
  echo "expected old password to fail login after change-password, got ${old_login_status}" >&2
  exit 1
fi

# === Phase 2: forgot-password / reset-password / regenerate recovery code ===

forgot_response="$(curl -fsS -X POST "${BASE_URL}/auth/forgot-password" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"recovery_code\":\"${recovery_code}\"}")"
reset_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["reset_token"])' <<<"${forgot_response}")"
if [[ -z "${reset_token}" ]]; then
  echo "missing reset_token from forgot-password response" >&2
  exit 1
fi

RESET_PASSWORD="post reset runtime smoke password"
reset_response="$(curl -fsS -X POST "${BASE_URL}/auth/reset-password" \
  -H 'Content-Type: application/json' \
  -d "{\"reset_token\":\"${reset_token}\",\"new_password\":\"${RESET_PASSWORD}\"}")"
rotated_recovery_code="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["recovery_code"])' <<<"${reset_response}")"
if [[ -z "${rotated_recovery_code}" ]] || [[ "${rotated_recovery_code}" == "${recovery_code}" ]]; then
  echo "expected reset-password to rotate the recovery code" >&2
  exit 1
fi

post_reset_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${device1_token}")"
if [[ "${post_reset_status}" != "401" ]]; then
  echo "expected reset-password to revoke all sessions, got ${post_reset_status}" >&2
  exit 1
fi

old_recovery_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/forgot-password" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"recovery_code\":\"${recovery_code}\"}")"
if [[ "${old_recovery_status}" != "401" ]]; then
  echo "expected old recovery code to fail after rotation, got ${old_recovery_status}" >&2
  exit 1
fi

post_reset_login_response="$(curl -fsS -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"password\":\"${RESET_PASSWORD}\"}")"
post_reset_session_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${post_reset_login_response}")"
if [[ -z "${post_reset_session_token}" ]]; then
  echo "missing session token from post-reset login response" >&2
  exit 1
fi

regenerate_wrong_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/recovery-code/regenerate" \
  -H "Authorization: Bearer ${post_reset_session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"wrong password value 12345"}')"
if [[ "${regenerate_wrong_status}" != "401" ]]; then
  echo "expected regenerate with wrong password to return 401, got ${regenerate_wrong_status}" >&2
  exit 1
fi

regenerate_response="$(curl -fsS -X POST "${BASE_URL}/auth/recovery-code/regenerate" \
  -H "Authorization: Bearer ${post_reset_session_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"${RESET_PASSWORD}\"}")"
regenerated_recovery_code="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["recovery_code"])' <<<"${regenerate_response}")"
if [[ -z "${regenerated_recovery_code}" ]] || [[ "${regenerated_recovery_code}" == "${rotated_recovery_code}" ]]; then
  echo "expected regenerate to issue a new recovery code" >&2
  exit 1
fi

post_regenerate_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${post_reset_session_token}")"
if [[ "${post_regenerate_status}" != "401" ]]; then
  echo "expected regenerate to revoke all sessions, got ${post_regenerate_status}" >&2
  exit 1
fi

prev_recovery_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/forgot-password" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"recovery_code\":\"${rotated_recovery_code}\"}")"
if [[ "${prev_recovery_status}" != "401" ]]; then
  echo "expected reset-issued recovery code to fail after regenerate, got ${prev_recovery_status}" >&2
  exit 1
fi

curl -fsS -X POST "${BASE_URL}/auth/forgot-password" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${LOGIN}\",\"recovery_code\":\"${regenerated_recovery_code}\"}" >/dev/null

# === Phase 3: TOTP 2FA enroll / verify / login challenge ===
# Uses a fresh account so it is independent of the password rotation above. This
# phase doubles as a deploy-wiring guard: if FIELD_ENCRYPTION_KEY had not reached
# the container, enrollment would return 503 here instead of a secret.

totp_code() {
  "${PYTHON}" - "$1" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret = sys.argv[1].upper()
key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
counter = int(time.time()) // 30
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
print("%06d" % (binary % 1000000))
PY
}

TOTP_LOGIN="totp-selftest-$(date +%s)@example.com"
TOTP_PASSWORD="totp runtime smoke password"

totp_register_response="$(curl -fsS -X POST "${BASE_URL}/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${TOTP_LOGIN}\",\"password\":\"${TOTP_PASSWORD}\"}")"
totp_session_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${totp_register_response}")"
if [[ -z "${totp_session_token}" ]]; then
  echo "missing session token from totp account register response" >&2
  exit 1
fi

# Enrollment requires the current password.
enroll_wrong_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/totp/enroll" \
  -H "Authorization: Bearer ${totp_session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"wrong password value 12345"}')"
if [[ "${enroll_wrong_status}" != "401" ]]; then
  echo "expected totp enroll with wrong password to return 401, got ${enroll_wrong_status}" >&2
  exit 1
fi

enroll_response="$(curl -fsS -X POST "${BASE_URL}/auth/totp/enroll" \
  -H "Authorization: Bearer ${totp_session_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"${TOTP_PASSWORD}\"}")"
totp_secret="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["secret_base32"])' <<<"${enroll_response}")"
if [[ -z "${totp_secret}" ]]; then
  echo "missing secret_base32 from totp enroll (is FIELD_ENCRYPTION_KEY configured?)" >&2
  exit 1
fi

# A wrong code must not complete enrollment.
verify_wrong_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/totp/verify" \
  -H "Authorization: Bearer ${totp_session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"code":"000000"}')"
if [[ "${verify_wrong_status}" == "200" ]]; then
  echo "expected totp verify with a wrong code to fail, got 200" >&2
  exit 1
fi

totp_verify_response="$(curl -fsS -X POST "${BASE_URL}/auth/totp/verify" \
  -H "Authorization: Bearer ${totp_session_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"code\":\"$(totp_code "${totp_secret}")\"}")"
totp_verify_recovery="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin).get("recovery_code") or "")' <<<"${totp_verify_response}")"
if [[ -z "${totp_verify_recovery}" ]]; then
  echo "expected totp verify to return a rotated recovery code" >&2
  exit 1
fi

# With TOTP enabled, login must return a challenge and withhold the session.
totp_login_response="$(curl -fsS -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${TOTP_LOGIN}\",\"password\":\"${TOTP_PASSWORD}\"}")"
totp_challenge_id="$("${PYTHON}" -c 'import json,sys; print((json.load(sys.stdin).get("totp_challenge") or {}).get("challenge_id",""))' <<<"${totp_login_response}")"
totp_login_session="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin).get("session_token") or "")' <<<"${totp_login_response}")"
if [[ -z "${totp_challenge_id}" ]]; then
  echo "expected login of a TOTP-enabled account to return a challenge id" >&2
  exit 1
fi
if [[ -n "${totp_login_session}" ]]; then
  echo "expected login of a TOTP-enabled account to withhold the session token until the challenge is met" >&2
  exit 1
fi

# The step CAS rejects reusing the step enrollment just claimed; wait for the
# next 30s window so the challenge code maps to a fresh, higher step.
sleep "$(( 31 - $(date +%s) % 30 ))"

totp_challenge_response="$(curl -fsS -X POST "${BASE_URL}/auth/totp/challenge" \
  -H 'Content-Type: application/json' \
  -d "{\"challenge_id\":\"${totp_challenge_id}\",\"code\":\"$(totp_code "${totp_secret}")\"}")"
totp_challenge_session="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${totp_challenge_response}")"
if [[ -z "${totp_challenge_session}" ]]; then
  echo "missing session token from totp challenge response" >&2
  exit 1
fi

curl -fsS "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${totp_challenge_session}" >/dev/null

# === Phase 4: DELETE /account erases the account and everything it owns ===

delete_unauth_status="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${BASE_URL}/account")"
if [[ "${delete_unauth_status}" != "401" ]]; then
  echo "expected unauthenticated DELETE /account to return 401, got ${delete_unauth_status}" >&2
  exit 1
fi

DELETE_LOGIN="delete-selftest-$(date +%s)@example.com"
DELETE_PASSWORD="correct horse battery staple delete"

delete_register_response="$(curl -fsS -X POST "${BASE_URL}/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${DELETE_LOGIN}\",\"password\":\"${DELETE_PASSWORD}\"}")"
delete_session_token="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["session_token"])' <<<"${delete_register_response}")"
if [[ -z "${delete_session_token}" ]]; then
  echo "missing session token from delete-account register response" >&2
  exit 1
fi

curl -fsS -X POST "${BASE_URL}/sync/devices" \
  -H "Authorization: Bearer ${delete_session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"device-delete-1","device_label":"CI delete smoke"}' >/dev/null

delete_blob_payload="$("${PYTHON}" - <<'PY'
import base64, hashlib, json
ciphertext = b"delete-account-smoke-ciphertext"
print(json.dumps({
    "schema_version": 1,
    "generation": 1,
    "expected_generation": 0,
    "checksum_sha256": hashlib.sha256(ciphertext).hexdigest(),
    "ciphertext_base64": base64.b64encode(ciphertext).decode("ascii"),
}))
PY
)"
curl -fsS -X PUT "${BASE_URL}/sync/blob" \
  -H "Authorization: Bearer ${delete_session_token}" \
  -H 'Content-Type: application/json' \
  -d "${delete_blob_payload}" >/dev/null

wrong_password_delete_status="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${BASE_URL}/account" \
  -H "Authorization: Bearer ${delete_session_token}" \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"not the account password"}')"
if [[ "${wrong_password_delete_status}" != "401" ]]; then
  echo "expected DELETE /account with a wrong current_password to return 401, got ${wrong_password_delete_status}" >&2
  exit 1
fi

delete_response="$(curl -fsS -X DELETE "${BASE_URL}/account" \
  -H "Authorization: Bearer ${delete_session_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"${DELETE_PASSWORD}\"}")"
delete_status_field="$("${PYTHON}" -c 'import json,sys; print(json.load(sys.stdin)["status"])' <<<"${delete_response}")"
if [[ "${delete_status_field}" != "account_deleted" ]]; then
  echo "expected account_deleted status from DELETE /account, got: ${delete_response}" >&2
  exit 1
fi

post_delete_status="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/sync/capabilities" \
  -H "Authorization: Bearer ${delete_session_token}")"
if [[ "${post_delete_status}" != "401" ]]; then
  echo "expected the deleted account's own session to stop authenticating, got ${post_delete_status}" >&2
  exit 1
fi

post_delete_login_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${DELETE_LOGIN}\",\"password\":\"${DELETE_PASSWORD}\"}")"
if [[ "${post_delete_login_status}" != "401" ]]; then
  echo "expected login to fail for a deleted account, got ${post_delete_login_status}" >&2
  exit 1
fi

# Repeat DELETE /account with the same (now-revoked) bearer token: the
# account's data is gone either way, and since the session died with the
# account, the caller sees 401 rather than a second 200 or a 500 -- that is
# the idempotent outcome at the HTTP layer (see docs/self-hosting.md #
# "Account Deletion" for why the repeat surfaces as unauthenticated instead
# of a second success).
repeat_delete_status="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${BASE_URL}/account" \
  -H "Authorization: Bearer ${delete_session_token}" \
  -H 'Content-Type: application/json' \
  -d "{\"current_password\":\"${DELETE_PASSWORD}\"}")"
if [[ "${repeat_delete_status}" != "401" ]]; then
  echo "expected repeat DELETE /account with a revoked token to return 401, got ${repeat_delete_status}" >&2
  exit 1
fi
