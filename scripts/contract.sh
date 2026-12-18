#!/usr/bin/env bash
# Builds ghcr.io/geoctrl/auth-kit-server:<version>, brings up the compose stack, runs the
# contract tests against it, and tears it down (KEEP_STACK=1 to leave it up).
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=$(bun -e 'console.log(require("./package.json").version)')
export AUTH_KIT_IMAGE="ghcr.io/geoctrl/auth-kit-server:${VERSION}"
export AUTH_PORT="${AUTH_PORT:-3100}" BACKEND_PORT="${BACKEND_PORT:-3200}" PG_PORT="${PG_PORT:-5434}"
export AUTH_STRICT_PORT="${AUTH_STRICT_PORT:-3101}"
PROJECT="${COMPOSE_PROJECT:-authkit-server-contract}"
ANDROID_ORIGIN="android:apk-key-hash:authkit-contract-test"
export PASSKEY_ORIGINS="http://localhost:${AUTH_PORT},https://localhost,${ANDROID_ORIGIN}"
export GOOGLE_CLIENT_IDS="contract-google-web,contract-google-ios"
export GOOGLE_CLIENT_SECRET="contract-google-secret"

if [[ "${SKIP_BUILD:-}" != "1" ]]; then
  docker build -t "$AUTH_KIT_IMAGE" .
fi

cleanup() {
  if [[ "${KEEP_STACK:-}" != "1" ]]; then
    docker compose -p "$PROJECT" --profile strict down -v >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

docker compose -p "$PROJECT" --profile strict down -v >/dev/null 2>&1 || true
docker compose -p "$PROJECT" up -d --wait --no-build
# The strict service starts after `auth` has migrated the database.
docker compose -p "$PROJECT" --profile strict up -d --no-build auth-strict

for port in "$AUTH_PORT" "$AUTH_STRICT_PORT"; do
  for _ in $(seq 1 60); do
    curl -fsS "http://localhost:${port}/health" >/dev/null 2>&1 && break
    sleep 1
  done
done

CONTRACT_AUTH_URL="http://localhost:${AUTH_PORT}" \
CONTRACT_BACKEND_URL="http://localhost:${BACKEND_PORT}" \
CONTRACT_DATABASE_URL="postgres://authkit:authkit@localhost:${PG_PORT}/authkit" \
CONTRACT_ANDROID_ORIGIN="$ANDROID_ORIGIN" \
CONTRACT_STRICT_URL="http://localhost:${AUTH_STRICT_PORT}" \
CONTRACT_COMPOSE_PROJECT="$PROJECT" \
  bun test test/contract "$@"
