#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CONFIG_PATH="${OPENCLAW_CONFIG_PATH:-${HOME}/.openclaw/openclaw.json}"
WORKSPACE_ROOT="${GK_WORKSPACE:-$PWD}"
MCP_URL="${GK_MCP_URL:-http://localhost:8081/mcp}"
PLUGIN_PATH="${ROOT_DIR}/openclaw-plugin"
START_STACK=1
RUN_BUILD=1
DOCTOR_REQUIRE_MCP=1
COMPOSE_FILES=(-f docker-compose.yml -f docker-compose.host.yml -f docker-compose.workspace.yml)

usage() {
  cat <<'EOF'
Usage: scripts/openclaw_first_run.sh [options]

Options:
  --config PATH          OpenClaw config path (default: $OPENCLAW_CONFIG_PATH or ~/.openclaw/openclaw.json)
  --workspace-root PATH  Workspace root mounted into runner (default: $GK_WORKSPACE or current directory)
  --mcp-url URL          Gatekeeper MCP URL (default: http://localhost:8081/mcp)
  --plugin-path PATH     OpenClaw plugin path (default: ./openclaw-plugin)
  --skip-stack           Do not start docker compose stack
  --no-build             Start stack without --build
  --no-require-mcp       Allow doctor to pass if MCP reachability check is unavailable
  -h, --help             Show help
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

wait_for_mcp() {
  local payload='{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"session_id":"first-run-health","agent_id":"first-run-health"}}'
  for _ in $(seq 1 45); do
    if curl -fsS -m 2 -H "Content-Type: application/json" -d "${payload}" "${MCP_URL}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "MCP endpoint did not become ready: ${MCP_URL}" >&2
  exit 1
}

smoke_check() {
  local payload='{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"first-run-smoke","agent_id":"first-run-smoke"}}'
  local out
  out="$(curl -fsS -m 3 -H "Content-Type: application/json" -d "${payload}" "${MCP_URL}")"
  echo "${out}" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null
  echo "${out}" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG_PATH="$2"
      shift 2
      ;;
    --workspace-root)
      WORKSPACE_ROOT="$2"
      shift 2
      ;;
    --mcp-url)
      MCP_URL="$2"
      shift 2
      ;;
    --plugin-path)
      PLUGIN_PATH="$2"
      shift 2
      ;;
    --skip-stack)
      START_STACK=0
      shift
      ;;
    --no-build)
      RUN_BUILD=0
      shift
      ;;
    --no-require-mcp)
      DOCTOR_REQUIRE_MCP=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

require_cmd docker
require_cmd curl
require_cmd jq

export GK_WORKSPACE="${WORKSPACE_ROOT}"

if [[ ${START_STACK} -eq 1 ]]; then
  if [[ ${RUN_BUILD} -eq 1 ]]; then
    docker compose "${COMPOSE_FILES[@]}" up -d --build
  else
    docker compose "${COMPOSE_FILES[@]}" up -d
  fi
  wait_for_mcp
fi

scripts/openclaw_harden_setup.sh \
  --config "${CONFIG_PATH}" \
  --workspace-root "${WORKSPACE_ROOT}" \
  --mcp-url "${MCP_URL}" \
  --plugin-path "${PLUGIN_PATH}"

if [[ ${DOCTOR_REQUIRE_MCP} -eq 1 ]]; then
  scripts/openclaw_harden_doctor.sh \
    --config "${CONFIG_PATH}" \
    --plugin-path "${PLUGIN_PATH}" \
    --mcp-url "${MCP_URL}" \
    --require-mcp
else
  scripts/openclaw_harden_doctor.sh \
    --config "${CONFIG_PATH}" \
    --plugin-path "${PLUGIN_PATH}" \
    --mcp-url "${MCP_URL}"
fi

smoke_check

cat <<EOF
OpenClaw first-run hardening complete.

Export this before launching OpenClaw:
  export OPENCLAW_CONFIG_PATH="${CONFIG_PATH}"

Smoke prompt:
  "List files using gk.shell.exec with argv [\"ls\",\"-la\",\"/workspace\"]."
EOF
