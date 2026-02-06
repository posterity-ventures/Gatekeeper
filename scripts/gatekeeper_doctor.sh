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
FORMAT="text"

FAILURES=0
WARNINGS=0

EXIT_OK=0
EXIT_USAGE=2
EXIT_DEPENDENCY=3
EXIT_UNHEALTHY=10

CHECKS_FILE="$(mktemp)"
trap 'rm -f "${CHECKS_FILE}"' EXIT

usage() {
  cat <<'USAGE'
Usage: scripts/gatekeeper_doctor.sh [options]

Options:
  --health-url URL         Gatekeeper API health endpoint (default: http://localhost:8080/healthz)
  --mcp-url URL            Gatekeeper MCP endpoint (default: http://localhost:8081/mcp)
  --openclaw-config PATH   Optional OpenClaw config path to validate
  --compose-file PATH      Compose file (repeatable, default: -f docker-compose.yml)
  --skip-topology          Skip compose topology checks
  --format FORMAT          Output format: text|json (default: text)
  -h, --help               Show help

Exit codes:
  0  Healthy
  2  Invalid invocation/arguments
  3  Dependency missing
  10 Health checks failed
USAGE
}

record_check() {
  local status="$1"
  local name="$2"
  local message="$3"
  local remediation="$4"

  case "${status}" in
    fail) FAILURES=$((FAILURES + 1)) ;;
    warn) WARNINGS=$((WARNINGS + 1)) ;;
  esac

  if [[ "${FORMAT}" == "text" ]]; then
    case "${status}" in
      ok) echo "[OK] ${message}" ;;
      warn) echo "[WARN] ${message}" ;;
      fail) echo "[FAIL] ${message}" >&2 ;;
    esac
  fi

  jq -nc \
    --arg name "${name}" \
    --arg status "${status}" \
    --arg message "${message}" \
    --arg remediation "${remediation}" \
    '{name: $name, status: $status, message: $message, remediation: $remediation}' >> "${CHECKS_FILE}"
}

finish() {
  local exit_code="$1"
  local status="HEALTHY"
  local checks_json

  if [[ "${exit_code}" -ne 0 ]]; then
    status="UNHEALTHY"
  fi

  checks_json="$(jq -s '.' "${CHECKS_FILE}")"

  if [[ "${FORMAT}" == "json" ]]; then
    jq -n \
      --arg status "${status}" \
      --argjson exit_code "${exit_code}" \
      --argjson warnings "${WARNINGS}" \
      --argjson failures "${FAILURES}" \
      --argjson checks "${checks_json}" \
      '{
        status: $status,
        exit_code: $exit_code,
        warnings: $warnings,
        failures: $failures,
        checks: $checks
      }'
  else
    echo "Gatekeeper doctor status: ${status} (${FAILURES} failures, ${WARNINGS} warnings)"
  fi

  exit "${exit_code}"
}

check_dependency() {
  local cmd="$1"
  local name="$2"
  local remediation="$3"
  if command -v "${cmd}" >/dev/null 2>&1; then
    record_check "ok" "dependency.${name}" "Dependency present: ${cmd}" ""
    return 0
  fi
  record_check "fail" "dependency.${name}" "Missing required command: ${cmd}" "${remediation}"
  return 1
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
    --format)
      FORMAT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit ${EXIT_OK}
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit ${EXIT_USAGE}
      ;;
  esac
done

if [[ "${FORMAT}" != "text" && "${FORMAT}" != "json" ]]; then
  echo "Invalid --format: ${FORMAT} (expected text|json)" >&2
  exit ${EXIT_USAGE}
fi

if ! command -v jq >/dev/null 2>&1; then
  if [[ "${FORMAT}" == "json" ]]; then
    cat <<'JSON'
{"status":"UNHEALTHY","exit_code":3,"warnings":0,"failures":1,"checks":[{"name":"dependency.jq","status":"fail","message":"Missing required command: jq","remediation":"Install jq and re-run doctor."}]}
JSON
  else
    echo "[FAIL] Missing required command: jq" >&2
    echo "Gatekeeper doctor status: UNHEALTHY (1 failures, 0 warnings)"
  fi
  exit ${EXIT_DEPENDENCY}
fi

check_dependency curl "curl" "Install curl and re-run doctor."
if [[ ${CHECK_TOPOLOGY} -eq 1 ]]; then
  check_dependency docker "docker" "Install Docker Desktop/Engine and re-run doctor."
fi

if [[ ${FAILURES} -gt 0 ]]; then
  finish ${EXIT_DEPENDENCY}
fi

if curl -fsS -m 3 "${HEALTH_URL}" >/dev/null 2>&1; then
  record_check "ok" "api.health" "API health reachable (${HEALTH_URL})" ""
else
  record_check "fail" "api.health" "API health unreachable (${HEALTH_URL})" "Ensure gatekeeper-api is running and port mapping is correct."
fi

MCP_PAYLOAD='{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"doctor","agent_id":"doctor"}}'
MCP_RESULT="$(curl -fsS -m 4 -H "Content-Type: application/json" -d "${MCP_PAYLOAD}" "${MCP_URL}" 2>/dev/null || true)"
if [[ -z "${MCP_RESULT}" ]]; then
  record_check "fail" "mcp.reachable" "MCP endpoint unreachable (${MCP_URL})" "Ensure mcp-server is running and reachable from this host."
else
  if echo "${MCP_RESULT}" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null; then
    record_check "ok" "mcp.tools.fs_read" "MCP tools/list contains fs.read" ""
  else
    record_check "fail" "mcp.tools.fs_read" "MCP tools/list missing fs.read" "Verify MCP tool shaping baseline in mcp-server."
  fi

  if echo "${MCP_RESULT}" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null; then
    record_check "ok" "mcp.tools.shell_exec" "MCP tools/list contains shell.exec" ""
  else
    record_check "fail" "mcp.tools.shell_exec" "MCP tools/list missing shell.exec" "Verify MCP tool shaping baseline in mcp-server."
  fi
fi

if [[ -n "${OPENCLAW_CONFIG_PATH}" ]]; then
  if [[ ! -f "${OPENCLAW_CONFIG_PATH}" ]]; then
    record_check "fail" "openclaw.config.exists" "OpenClaw config missing (${OPENCLAW_CONFIG_PATH})" "Pass a valid --openclaw-config path or generate config via openclaw_harden_setup.sh."
  else
    if jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
      record_check "ok" "openclaw.plugin.enabled" "OpenClaw config enables openclaw-plugin" ""
    else
      record_check "fail" "openclaw.plugin.enabled" "OpenClaw config must enable openclaw-plugin" "Run scripts/openclaw_harden_setup.sh with this config path."
    fi

    if jq -e '.tools.deny // [] | index("group:openclaw") != null' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
      record_check "ok" "openclaw.tools.deny_group" "OpenClaw config denies group:openclaw" ""
    else
      record_check "fail" "openclaw.tools.deny_group" "OpenClaw config must deny group:openclaw" "Run scripts/openclaw_harden_setup.sh to enforce hardening defaults."
    fi

    for tool in gk.shell.exec gk.fs.read gk.fs.write gk.net.fetch; do
      if jq -e --arg tool "${tool}" '.tools.allow // [] | index($tool) != null' "${OPENCLAW_CONFIG_PATH}" >/dev/null; then
        record_check "ok" "openclaw.tools.allow.${tool//./_}" "OpenClaw config allows ${tool}" ""
      else
        record_check "fail" "openclaw.tools.allow.${tool//./_}" "OpenClaw config missing ${tool}" "Run scripts/openclaw_harden_setup.sh to repopulate tools.allow entries."
      fi
    done
  fi
fi

if [[ ${CHECK_TOPOLOGY} -eq 1 ]]; then
  COMPOSE_JSON="$(docker compose "${COMPOSE_ARGS[@]}" config --format json 2>/dev/null || true)"
  if [[ -z "${COMPOSE_JSON}" ]]; then
    record_check "fail" "compose.render" "Unable to render docker compose config for topology checks" "Validate compose files and docker compose version."
  else
    for net in gk_agent_net gk_runner_net gk_egress_net; do
      if echo "${COMPOSE_JSON}" | jq -e --arg net "${net}" '.networks | has($net)' >/dev/null; then
        record_check "ok" "compose.network.${net}" "Compose defines network ${net}" ""
      else
        record_check "fail" "compose.network.${net}" "Compose missing network ${net}" "Ensure ${net} exists under top-level compose networks."
      fi
    done

    if echo "${COMPOSE_JSON}" | jq -e '.services["gatekeeper-api"].networks | has("gk_agent_net") and has("gk_runner_net")' >/dev/null; then
      record_check "ok" "compose.attachments.gatekeeper_api" "gatekeeper-api is attached to gk_agent_net and gk_runner_net" ""
    else
      record_check "fail" "compose.attachments.gatekeeper_api" "gatekeeper-api network attachments are incomplete" "Attach gatekeeper-api to gk_agent_net and gk_runner_net."
    fi

    if echo "${COMPOSE_JSON}" | jq -e '.services["sandbox-runner"].networks | has("gk_runner_net")' >/dev/null; then
      record_check "ok" "compose.attachments.sandbox_runner" "sandbox-runner is attached to gk_runner_net" ""
    else
      record_check "fail" "compose.attachments.sandbox_runner" "sandbox-runner must be attached to gk_runner_net" "Attach sandbox-runner to gk_runner_net only."
    fi

    if echo "${COMPOSE_JSON}" | jq -e '.services["egress-proxy"].networks | has("gk_agent_net") and has("gk_egress_net")' >/dev/null; then
      record_check "ok" "compose.attachments.egress_proxy" "egress-proxy is attached to gk_agent_net and gk_egress_net" ""
    else
      record_check "fail" "compose.attachments.egress_proxy" "egress-proxy network attachments are incomplete" "Attach egress-proxy to gk_agent_net and gk_egress_net."
    fi

    GK_ENV_RESOLVED="$(echo "${COMPOSE_JSON}" | jq -r '.services["gatekeeper-api"].environment.GK_ENV // "dev"')"
    GK_RUNNER_SECRET_RESOLVED="$(echo "${COMPOSE_JSON}" | jq -r '.services["gatekeeper-api"].environment.GK_RUNNER_SHARED_SECRET // ""')"
    if [[ "${GK_ENV_RESOLVED}" != "dev" ]] && [[ -z "${GK_RUNNER_SECRET_RESOLVED}" || "${GK_RUNNER_SECRET_RESOLVED}" == "dev-secret-change-me" ]]; then
      record_check "warn" "compose.runner_secret" "GK_ENV=${GK_ENV_RESOLVED} with insecure or missing GK_RUNNER_SHARED_SECRET" "Set a non-default GK_RUNNER_SHARED_SECRET when GK_ENV is not dev."
    else
      record_check "ok" "compose.runner_secret" "Runner secret configuration is acceptable for GK_ENV=${GK_ENV_RESOLVED}" ""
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
            record_check "ok" "runtime.network.${net}" "Runtime network exists (${net})" ""
          else
            record_check "fail" "runtime.network.${net}" "Runtime network missing (${net})" "Start stack with expected compose files to create network ${net}."
          fi
        done

        if docker inspect "${API_CID}" | jq -e --arg net "${AGENT_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null &&
          docker inspect "${API_CID}" | jq -e --arg net "${RUNNER_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          record_check "ok" "runtime.attachments.gatekeeper_api" "gatekeeper-api runtime networks are correct" ""
        else
          record_check "fail" "runtime.attachments.gatekeeper_api" "gatekeeper-api runtime networks are incorrect" "Recreate gatekeeper-api container with expected network attachments."
        fi

        if docker inspect "${RUNNER_CID}" | jq -e --arg net "${RUNNER_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          record_check "ok" "runtime.attachments.sandbox_runner" "sandbox-runner runtime network is correct" ""
        else
          record_check "fail" "runtime.attachments.sandbox_runner" "sandbox-runner runtime network is incorrect" "Recreate sandbox-runner container with gk_runner_net only."
        fi

        if docker inspect "${EGRESS_CID}" | jq -e --arg net "${EGRESS_NET_REAL}" '.[0].NetworkSettings.Networks | has($net)' >/dev/null; then
          record_check "ok" "runtime.attachments.egress_proxy" "egress-proxy runtime network includes gk_egress_net" ""
        else
          record_check "fail" "runtime.attachments.egress_proxy" "egress-proxy runtime network missing gk_egress_net" "Recreate egress-proxy container with gk_egress_net attached."
        fi
      else
        record_check "warn" "runtime.containers.present" "Runtime topology checks skipped (containers not running)" "Start stack with docker compose up before running runtime topology checks."
      fi
    else
      record_check "warn" "runtime.network_names" "Runtime topology checks skipped (compose network names unresolved)" "Ensure compose config defines named networks for agent/runner/egress."
    fi
  fi
fi

if [[ ${FAILURES} -gt 0 ]]; then
  finish ${EXIT_UNHEALTHY}
fi

finish ${EXIT_OK}
