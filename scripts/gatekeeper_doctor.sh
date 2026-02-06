#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

HEALTH_URL="${GK_HEALTH_URL:-http://localhost:8080/healthz}"
MCP_URL="${GK_MCP_URL:-http://localhost:8081/mcp}"
OPENCLAW_CONFIG_PATH=""
CHECK_TOPOLOGY=1
COMPOSE_ARGS=(-f docker-compose.yml)
COMPOSE_FILES_SET=0

FAILURES=0
WARNINGS=0

usage() {
  cat <<'EOF'
Usage: scripts/gatekeeper_doctor.sh [options]

Options:
  --health-url URL         Gatekeeper API health endpoint (default: http://localhost:8080/healthz)
  --mcp-url URL            Gatekeeper MCP endpoint (default: http://localhost:8081/mcp)
  --openclaw-config PATH   Optional OpenClaw config path to validate
  --compose-file PATH      Compose file (repeatable, default: -f docker-compose.yml)
  --skip-topology          Skip compose topology checks
  -h, --help               Show help
EOF
}

check_ok() {
  echo "[OK] $1"
}

check_warn() {
  echo "[WARN] $1"
  WARNINGS=$((WARNINGS + 1))
}

check_fail() {
  echo "[FAIL] $1" >&2
  FAILURES=$((FAILURES + 1))
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    check_fail "Missing required command: $1"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --health-url)
      HEALTH_URL="$2"
      shift 2
      ;;
    --mcp-url)
      MCP_URL="$2"
      shift 2
      ;;
    --openclaw-config)
      OPENCLAW_CONFIG_PATH="$2"
      shift 2
      ;;
    --compose-file)
      if [[ ${COMPOSE_FILES_SET} -eq 0 ]]; then
        COMPOSE_ARGS=()
        COMPOSE_FILES_SET=1
      fi
      COMPOSE_ARGS+=(-f "$2")
      shift 2
      ;;
    --skip-topology)
      CHECK_TOPOLOGY=0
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

require_cmd curl
require_cmd jq
require_cmd docker

if [[ ${FAILURES} -gt 0 ]]; then
  echo "Gatekeeper doctor status: UNHEALTHY (${FAILURES} failures, ${WARNINGS} warnings)" >&2
  exit 1
fi

if curl -fsS -m 3 "${HEALTH_URL}" >/dev/null 2>&1; then
  check_ok "API health reachable (${HEALTH_URL})"
else
  check_fail "API health unreachable (${HEALTH_URL})"
fi

MCP_PAYLOAD='{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"doctor","agent_id":"doctor"}}'
MCP_RESULT="$(curl -fsS -m 4 -H "Content-Type: application/json" -d "${MCP_PAYLOAD}" "${MCP_URL}" 2>/dev/null || true)"
if [[ -z "${MCP_RESULT}" ]]; then
  check_fail "MCP endpoint unreachable (${MCP_URL})"
else
  if echo "${MCP_RESULT}" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null; then
    check_ok "MCP tools/list contains fs.read"
  else
    check_fail "MCP tools/list missing fs.read"
  fi
  if echo "${MCP_RESULT}" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null; then
    check_ok "MCP tools/list contains shell.exec"
  else
    check_fail "MCP tools/list missing shell.exec"
  fi
fi

if [[ -n "${OPENCLAW_CONFIG_PATH}" ]]; then
  if [[ ! -f "${OPENCLAW_CONFIG_PATH}" ]]; then
    check_fail "OpenClaw config missing (${OPENCLAW_CONFIG_PATH})"
  else
    if jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
      check_ok "OpenClaw config enables openclaw-plugin"
    else
      check_fail "OpenClaw config must enable openclaw-plugin"
    fi
    if jq -e '.tools.deny // [] | index("group:openclaw") != null' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
      check_ok "OpenClaw config denies group:openclaw"
    else
      check_fail "OpenClaw config must deny group:openclaw"
    fi
    for tool in gk.shell.exec gk.fs.read gk.fs.write gk.net.fetch; do
      if jq -e --arg tool "${tool}" '.tools.allow // [] | index($tool) != null' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
        check_ok "OpenClaw config allows ${tool}"
      else
        check_fail "OpenClaw config missing ${tool}"
      fi
    done
  fi
fi

if [[ ${CHECK_TOPOLOGY} -eq 1 ]]; then
  COMPOSE_JSON="$(docker compose "${COMPOSE_ARGS[@]}" config --format json 2>/dev/null || true)"
  if [[ -z "${COMPOSE_JSON}" ]]; then
    check_fail "Unable to render docker compose config for topology checks"
  else
    for net in gk_agent_net gk_runner_net gk_egress_net; do
      if echo "${COMPOSE_JSON}" | jq -e --arg net "${net}" '.networks | has($net)' >/dev/null; then
        check_ok "Compose defines network ${net}"
      else
        check_fail "Compose missing network ${net}"
      fi
    done

    if echo "${COMPOSE_JSON}" | jq -e '.services["gatekeeper-api"].networks | has("gk_agent_net") and has("gk_runner_net")' >/dev/null; then
      check_ok "gatekeeper-api is attached to gk_agent_net and gk_runner_net"
    else
      check_fail "gatekeeper-api network attachments are incomplete"
    fi
    if echo "${COMPOSE_JSON}" | jq -e '.services["sandbox-runner"].networks | has("gk_runner_net")' >/dev/null; then
      check_ok "sandbox-runner is attached to gk_runner_net"
    else
      check_fail "sandbox-runner must be attached to gk_runner_net"
    fi
    if echo "${COMPOSE_JSON}" | jq -e '.services["egress-proxy"].networks | has("gk_agent_net") and has("gk_egress_net")' >/dev/null; then
      check_ok "egress-proxy is attached to gk_agent_net and gk_egress_net"
    else
      check_fail "egress-proxy network attachments are incomplete"
    fi

    GK_ENV_RESOLVED="$(echo "${COMPOSE_JSON}" | jq -r '.services["gatekeeper-api"].environment.GK_ENV // "dev"')"
    GK_RUNNER_SECRET_RESOLVED="$(echo "${COMPOSE_JSON}" | jq -r '.services["gatekeeper-api"].environment.GK_RUNNER_SHARED_SECRET // ""')"
    if [[ "${GK_ENV_RESOLVED}" != "dev" ]] && [[ -z "${GK_RUNNER_SECRET_RESOLVED}" || "${GK_RUNNER_SECRET_RESOLVED}" == "dev-secret-change-me" ]]; then
      check_warn "GK_ENV=${GK_ENV_RESOLVED} with insecure or missing GK_RUNNER_SHARED_SECRET (runner_secret_invalid risk)"
    else
      check_ok "Runner secret configuration is acceptable for GK_ENV=${GK_ENV_RESOLVED}"
    fi

    AGENT_NET_REAL="$(echo "${COMPOSE_JSON}" | jq -r '.networks.gk_agent_net.name // empty')"
    RUNNER_NET_REAL="$(echo "${COMPOSE_JSON}" | jq -r '.networks.gk_runner_net.name // empty')"
    EGRESS_NET_REAL="$(echo "${COMPOSE_JSON}" | jq -r '.networks.gk_egress_net.name // empty')"
    if [[ -n "${AGENT_NET_REAL}" && -n "${RUNNER_NET_REAL}" && -n "${EGRESS_NET_REAL}" ]]; then
      API_CID="$(docker compose "${COMPOSE_ARGS[@]}" ps -q gatekeeper-api 2>/dev/null || true)"
      RUNNER_CID="$(docker compose "${COMPOSE_ARGS[@]}" ps -q sandbox-runner 2>/dev/null || true)"
      EGRESS_CID="$(docker compose "${COMPOSE_ARGS[@]}" ps -q egress-proxy 2>/dev/null || true)"

      if [[ -n "${API_CID}" && -n "${RUNNER_CID}" && -n "${EGRESS_CID}" ]]; then
        for net in "${AGENT_NET_REAL}" "${RUNNER_NET_REAL}" "${EGRESS_NET_REAL}"; do
          if docker network inspect "${net}" >/dev/null 2>&1; then
            check_ok "Runtime network exists (${net})"
          else
            check_fail "Runtime network missing (${net})"
          fi
        done

        if docker inspect "${API_CID}" | jq -e --arg net "${AGENT_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null &&
          docker inspect "${API_CID}" | jq -e --arg net "${RUNNER_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          check_ok "gatekeeper-api runtime networks are correct"
        else
          check_fail "gatekeeper-api runtime networks are incorrect"
        fi

        if docker inspect "${RUNNER_CID}" | jq -e --arg net "${RUNNER_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          check_ok "sandbox-runner runtime network is correct"
        else
          check_fail "sandbox-runner runtime network is incorrect"
        fi

        if docker inspect "${EGRESS_CID}" | jq -e --arg net "${EGRESS_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          check_ok "egress-proxy runtime network includes gk_egress_net"
        else
          check_fail "egress-proxy runtime network missing gk_egress_net"
        fi
      else
        check_warn "Runtime topology checks skipped (containers not running)"
      fi
    else
      check_warn "Runtime topology checks skipped (compose network names unresolved)"
    fi
  fi
fi

if [[ ${FAILURES} -gt 0 ]]; then
  echo "Gatekeeper doctor status: UNHEALTHY (${FAILURES} failures, ${WARNINGS} warnings)" >&2
  exit 1
fi

echo "Gatekeeper doctor status: HEALTHY (${WARNINGS} warnings)"
