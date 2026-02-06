#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

WORKSPACE_ROOT="${GK_WORKSPACE:-$PWD}"
OPENCLAW_CONFIG_PATH="${OPENCLAW_CONFIG_PATH:-${HOME}/.openclaw/openclaw.json}"
MCP_URL="${GK_MCP_URL:-http://localhost:8081/mcp}"
HEALTH_URL="${GK_HEALTH_URL:-http://localhost:8080/healthz}"
PLUGIN_PATH="${ROOT_DIR}/openclaw-plugin"
DRY_RUN=0
NON_INTERACTIVE=0
START_COMPOSE=1
COMPOSE_BUILD=1
COMPOSE_FILES=(-f docker-compose.yml -f docker-compose.host.yml -f docker-compose.workspace.yml)
COMPOSE_FILES_SET=0

usage() {
  cat <<'USAGE'
Usage: scripts/gatekeeper_bootstrap.sh [options]

Options:
  --workspace-root PATH     Workspace root mounted into runner (default: current directory)
  --openclaw-config PATH    OpenClaw config path (default: ~/.openclaw/openclaw.json)
  --mcp-url URL             MCP URL passed into hardening setup (default: http://localhost:8081/mcp)
  --health-url URL          API health URL passed into doctor checks (default: http://localhost:8080/healthz)
  --compose-file PATH       Compose file (repeatable; default includes docker-compose.yml + host + workspace)
  --plugin-path PATH        OpenClaw plugin path (default: ./openclaw-plugin)
  --dry-run                 Print commands only
  --non-interactive         Do not prompt; make deterministic choices
  --skip-compose            Skip docker compose up (assume stack already running)
  --no-build                Compose up without --build
  -h, --help                Show help
USAGE
}

require_cmd() {
  if command -v "$1" >/dev/null 2>&1; then
    return 0
  fi
  echo "Missing required command: $1" >&2
  exit 1
}

run_cmd() {
  if [[ ${DRY_RUN} -eq 1 ]]; then
    echo "[DRY-RUN] $*"
    return 0
  fi
  "$@"
}

prompt_yes_no() {
  local prompt="$1"
  local default_answer="$2"
  local reply

  if [[ ${NON_INTERACTIVE} -eq 1 ]]; then
    [[ "${default_answer}" == "yes" ]]
    return
  fi

  if [[ ! -t 0 ]]; then
    [[ "${default_answer}" == "yes" ]]
    return
  fi

  read -r -p "${prompt} [y/N]: " reply
  case "${reply}" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace-root)
      WORKSPACE_ROOT="$2"
      shift 2
      ;;
    --openclaw-config)
      OPENCLAW_CONFIG_PATH="$2"
      shift 2
      ;;
    --mcp-url)
      MCP_URL="$2"
      shift 2
      ;;
    --health-url)
      HEALTH_URL="$2"
      shift 2
      ;;
    --compose-file)
      if [[ ${COMPOSE_FILES_SET} -eq 0 ]]; then
        COMPOSE_FILES=()
        COMPOSE_FILES_SET=1
      fi
      COMPOSE_FILES+=(-f "$2")
      shift 2
      ;;
    --plugin-path)
      PLUGIN_PATH="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --skip-compose)
      START_COMPOSE=0
      shift
      ;;
    --no-build)
      COMPOSE_BUILD=0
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

if [[ ${DRY_RUN} -eq 0 ]]; then
  require_cmd docker
  require_cmd jq
  require_cmd curl
fi

mkdir -p "$(dirname "${OPENCLAW_CONFIG_PATH}")"

if [[ ! -f .env ]]; then
  if [[ ! -f .env.example ]]; then
    echo "Missing .env.example in repository root." >&2
    exit 1
  fi

  if prompt_yes_no "No .env found. Copy .env.example to .env?" "yes"; then
    run_cmd cp .env.example .env
  else
    echo "Cannot continue without .env. Create one and retry." >&2
    exit 1
  fi
fi

export GK_WORKSPACE="${WORKSPACE_ROOT}"

if [[ ${START_COMPOSE} -eq 1 ]]; then
  if [[ ${COMPOSE_BUILD} -eq 1 ]]; then
    run_cmd docker compose "${COMPOSE_FILES[@]}" up -d --build
  else
    run_cmd docker compose "${COMPOSE_FILES[@]}" up -d
  fi
fi

run_cmd scripts/openclaw_harden_setup.sh \
  --config "${OPENCLAW_CONFIG_PATH}" \
  --workspace-root "${WORKSPACE_ROOT}" \
  --mcp-url "${MCP_URL}" \
  --plugin-path "${PLUGIN_PATH}"

DOCTOR_COMPOSE_ARGS=()
for ((i=0; i<${#COMPOSE_FILES[@]}; i++)); do
  if [[ "${COMPOSE_FILES[$i]}" == "-f" ]] && [[ $((i + 1)) -lt ${#COMPOSE_FILES[@]} ]]; then
    DOCTOR_COMPOSE_ARGS+=(--compose-file "${COMPOSE_FILES[$((i + 1))]}")
  fi
done

run_cmd scripts/gatekeeper_doctor.sh \
  --health-url "${HEALTH_URL}" \
  --mcp-url "${MCP_URL}" \
  --openclaw-config "${OPENCLAW_CONFIG_PATH}" \
  "${DOCTOR_COMPOSE_ARGS[@]}" \
  --format text

cat <<DONE
Bootstrap complete.

OpenClaw config: ${OPENCLAW_CONFIG_PATH}
Workspace root: ${WORKSPACE_ROOT}
MCP URL: ${MCP_URL}

Next step:
  export OPENCLAW_CONFIG_PATH="${OPENCLAW_CONFIG_PATH}"
DONE
