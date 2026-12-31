#!/usr/bin/env bash
# Runs the upgrade and rollback commands of docs/upgrading.md as written there:
# from the last release to IMAGE and back. Every code block that follows a
# `<!-- steps: upgrade -->` or `<!-- steps: rollback -->` line is executed, in
# order. The settings the guide keeps in the environment file are exported here.
set -euo pipefail

IMAGE="${IMAGE:?IMAGE is required}"
# The release to start from. Move it to the newest one after each release.
RELEASE="${RELEASE:-ghcr.io/ovumcy/ovumcy-sync-community:v0.4.7@sha256:3f0c7569cc551e96d29996a2ad01ef5fac1e767a4fe2de169dc22b3a86bd4674}"
REGISTRY_IMAGE="registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
REGISTRY_PORT="${REGISTRY_PORT:-15000}"
BASE_URL="http://127.0.0.1:8080"
SERVICE="ovumcy-sync-community"
REGISTRY_NAME="upgrade-steps-registry-$$"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
guide="${repo}/docs/upgrading.md"
work="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="upgrade-steps-$$"
export COMPOSE_PATH_SEPARATOR=":"
export COMPOSE_FILE="docker-compose.yml:docker-compose.release.yml"

cleanup() {
  status=$?
  cd "${work}"
  if [[ "${status}" != 0 ]]; then
    docker compose logs --tail 40 >&2 || true
  fi
  docker compose down -v >/dev/null 2>&1 || true
  docker rm -f "${REGISTRY_NAME}" >/dev/null 2>&1 || true
  echo "the test's files are left in ${work}"
}
trap cleanup EXIT

cp "${repo}/docker-compose.yml" "${repo}/docker-compose.release.yml" "${work}/"
cd "${work}"

fail() {
  echo "$1" >&2
  exit 1
}

steps() {
  awk -v marker="<!-- steps: $1 -->" '
    { sub(/\r$/, "") }
    index($0, marker) { wanted = 1; next }
    /^ *```/ {
      if (inside) { inside = 0; next }
      if (wanted) { inside = 1; wanted = 0; match($0, /^ */); indent = RLENGTH; next }
    }
    inside { print substr($0, indent + 1) }
  ' "${guide}"
}

run_steps() {
  local commands
  commands="$(steps "$1")"
  [[ "${commands}" == *"docker compose pull"* && "${commands}" == *"docker compose up -d"* ]] ||
    fail "docs/upgrading.md has no complete '$1' steps"
  commands="${commands//<time>/${backup_time:-}}"
  echo "--- $1 steps from docs/upgrading.md"
  echo "${commands}"
  echo "---"
  bash -euo pipefail -c "${commands}"
}

use_image() {
  export SYNC_IMAGE="$1"
}

expect_running() {
  local container running
  container="$(docker compose ps -q "${SERVICE}")"
  running="$(docker inspect -f '{{.Config.Image}}' "${container}")"
  [[ "${running}" == "$1" ]] || fail "expected the server to run $1, it runs ${running}"
  for _ in $(seq 1 30); do
    if curl -fsS -o /dev/null "${BASE_URL}/readyz" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  fail "$1 never became ready"
}

post() {
  curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}$1" \
    -H 'Content-Type: application/json' \
    -d "{\"login\":\"$2\",\"password\":\"correct horse battery staple\"}"
}

expect_status() {
  [[ "$2" == "$3" ]] || fail "$1: expected $2, got $3"
}

if docker compose -f docker-compose.yml -f docker-compose.release.yml config >/dev/null 2>&1; then
  fail "docker-compose.release.yml accepted an unset SYNC_IMAGE"
fi

# A digest exists only for an image that came from a registry.
docker run -d --rm --name "${REGISTRY_NAME}" -p "127.0.0.1:${REGISTRY_PORT}:5000" "${REGISTRY_IMAGE}" >/dev/null
staged="127.0.0.1:${REGISTRY_PORT}/${SERVICE}"
docker tag "${IMAGE}" "${staged}:new"
for attempt in 1 2 3 4 5; do
  if docker push -q "${staged}:new" >/dev/null; then
    break
  fi
  [[ "${attempt}" != 5 ]] || fail "could not push the new image to the local registry"
  sleep 1
done
new_image="$(docker inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "${staged}:new" | grep "^${staged}@" | head -n 1)"
[[ -n "${new_image}" ]] || fail "the pushed image has no digest"
docker rmi "${staged}:new" >/dev/null

use_image "${RELEASE}"
docker compose run --rm "${SERVICE}" migrate
docker compose up -d
expect_running "${RELEASE}"
expect_status "register on the release" 201 "$(post /auth/register before@example.com)"

use_image "${new_image}"
run_steps upgrade
expect_running "${new_image}"
expect_status "sign in after the upgrade" 200 "$(post /auth/login before@example.com)"
expect_status "register after the upgrade" 201 "$(post /auth/register after@example.com)"

backup="$(sudo find ./backup -name 'before-upgrade-*.sqlite')"
[[ "$(wc -l <<<"${backup}")" == 1 && -n "${backup}" ]] || fail "expected one backup, found: ${backup}"
backup_time="${backup##*/before-upgrade-}"
backup_time="${backup_time%.sqlite}"

use_image "${RELEASE}"
run_steps rollback
expect_running "${RELEASE}"
expect_status "sign in after the rollback" 200 "$(post /auth/login before@example.com)"
expect_status "sign in to an account newer than the backup" 401 "$(post /auth/login after@example.com)"

echo "upgrade and rollback steps passed"
