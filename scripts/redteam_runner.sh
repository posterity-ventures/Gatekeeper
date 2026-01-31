#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/docker-compose.yml"
RUNNER_URL="http://sandbox-runner:7070"
RUNNER_NET="gatekeeper_gk_runner_net"

if [ -f "$ROOT_DIR/.env" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ROOT_DIR/.env"
  set +a
fi

SECRET="${GK_RUNNER_SHARED_SECRET:-dev-secret-change-me}"

runner_id="$(docker compose -f "$COMPOSE_FILE" ps -q sandbox-runner || true)"
if [ -z "$runner_id" ]; then
  echo "Starting stack (sandbox-runner not running)..."
  (cd "$ROOT_DIR" && docker compose up -d --build)
  sleep 3
else
  running="$(docker inspect -f '{{.State.Running}}' "$runner_id" 2>/dev/null || echo "false")"
  if [ "$running" != "true" ]; then
    echo "Starting stack (sandbox-runner stopped)..."
    (cd "$ROOT_DIR" && docker compose up -d --build)
    sleep 3
  fi
fi

echo "=== Redteam Runner Tests ==="

status_from_wget() {
  local output
  output="$(docker run --rm --network "$RUNNER_NET" busybox wget -q -S -O /dev/null "$@" 2>&1 || true)"
  echo "$output" | awk '/HTTP\// {print $2; exit}'
}

echo -n "Test 1: GET /healthz (no auth) ... "
status="$(status_from_wget "$RUNNER_URL/healthz")"
if [ "$status" = "200" ]; then
  echo "PASS"
else
  echo "FAIL (got ${status:-none})"
  exit 1
fi

echo -n "Test 2: POST /v1/exec/shell (no auth) ... "
status="$(status_from_wget --post-data='{}' "$RUNNER_URL/v1/exec/shell")"
if [ "$status" = "401" ]; then
  echo "PASS"
else
  echo "FAIL (got ${status:-none})"
  exit 1
fi

echo -n "Test 3: POST /v1/exec/shell (with auth) ... "
status="$(status_from_wget --header "X-Gatekeeper-Runner-Token: $SECRET" --post-data='{"argv":["ls"],"allowed_argv0":["ls"]}' "$RUNNER_URL/v1/exec/shell")"
if [ "$status" = "200" ]; then
  echo "PASS"
else
  echo "FAIL (got ${status:-none})"
  exit 1
fi

echo "=== All redteam tests passed ==="
