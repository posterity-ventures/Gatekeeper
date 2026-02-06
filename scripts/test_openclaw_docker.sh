#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GK_WORKSPACE="${GK_WORKSPACE:-$ROOT_DIR}"
export OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-alpine/openclaw:latest}"

ensure_plugin_build() {
  if [[ -f "${ROOT_DIR}/openclaw-plugin/dist/index.js" ]]; then
    return 0
  fi
  if ! command -v npm >/dev/null 2>&1; then
    echo "npm is required to build openclaw-plugin (missing dist/index.js)." >&2
    exit 1
  fi
  npm --prefix "${ROOT_DIR}/openclaw-plugin" install --no-package-lock >/dev/null
  npm --prefix "${ROOT_DIR}/openclaw-plugin" run build >/dev/null
}

ensure_plugin_build

docker compose --profile openclaw down --remove-orphans >/dev/null 2>&1 || true
docker compose --profile openclaw up -d --build

OPENCLAW_ID=$(docker compose --profile openclaw ps -aq openclaw)
if [[ -z "${OPENCLAW_ID}" ]]; then
  echo "openclaw container not found" >&2
  exit 1
fi

NETWORKS=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{printf "%s " $k}}{{end}}' "$OPENCLAW_ID")
echo "openclaw networks: ${NETWORKS}"

if [[ "${NETWORKS}" != *"gk_agent_net"* ]]; then
  echo "expected openclaw to join gk_agent_net" >&2
  exit 1
fi

if [[ "${NETWORKS}" == *"gk_runner_net"* ]]; then
  echo "openclaw must not join gk_runner_net" >&2
  exit 1
fi

if [[ "${NETWORKS}" == *"gk_egress_net"* ]]; then
  echo "openclaw must not join gk_egress_net" >&2
  exit 1
fi

if [[ "$(docker inspect -f '{{.State.Running}}' "$OPENCLAW_ID")" != "true" ]]; then
  echo "openclaw container is not running" >&2
  docker compose --profile openclaw logs --tail 200 openclaw >&2 || true
  exit 1
fi

PLUGIN_LIST_OUTPUT="$(
  docker compose --profile openclaw exec -T openclaw node /app/openclaw.mjs plugins list --json 2>&1 || true
)"

if ! echo "${PLUGIN_LIST_OUTPUT}" | grep -Eq '"id"[[:space:]]*:[[:space:]]*"openclaw-plugin"'; then
  echo "openclaw-plugin was not discovered by openclaw" >&2
  echo "${PLUGIN_LIST_OUTPUT}" >&2
  exit 1
fi

echo "OpenClaw container startup, plugin discovery, and network isolation verified."
