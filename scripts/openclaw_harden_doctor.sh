#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CONFIG_PATH="${OPENCLAW_CONFIG_PATH:-${HOME}/.openclaw/openclaw.json}"
PLUGIN_PATH="${ROOT_DIR}/openclaw-plugin"
REQUIRE_MCP=0
MCP_URL=""

usage() {
  cat <<'EOF'
Usage: scripts/openclaw_harden_doctor.sh [options]

Options:
  --config PATH         OpenClaw config path (default: $OPENCLAW_CONFIG_PATH or ~/.openclaw/openclaw.json)
  --plugin-path PATH    Gatekeeper OpenClaw plugin path (default: ./openclaw-plugin)
  --require-mcp         Fail if MCP endpoint check fails
  --mcp-url URL         MCP URL for active check (default: from config openclaw-plugin entry)
  -h, --help            Show help
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

FAILURES=0

check_ok() {
  echo "[OK] $1"
}

check_fail() {
  echo "[FAIL] $1" >&2
  FAILURES=$((FAILURES + 1))
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG_PATH="$2"
      shift 2
      ;;
    --plugin-path)
      PLUGIN_PATH="$2"
      shift 2
      ;;
    --require-mcp)
      REQUIRE_MCP=1
      shift
      ;;
    --mcp-url)
      MCP_URL="$2"
      shift 2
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

require_cmd jq
require_cmd python3

if [[ ! -f "${CONFIG_PATH}" ]]; then
  check_fail "Config file missing: ${CONFIG_PATH}"
  echo "Hardening status: UNHEALTHY"
  exit 1
fi

PLUGIN_PATH_ABS="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${PLUGIN_PATH}")"

if [[ -f "${PLUGIN_PATH_ABS}/openclaw.plugin.json" ]]; then
  check_ok "Plugin manifest exists (${PLUGIN_PATH_ABS}/openclaw.plugin.json)"
else
  check_fail "Plugin manifest missing (${PLUGIN_PATH_ABS}/openclaw.plugin.json)"
fi

if [[ -f "${PLUGIN_PATH_ABS}/dist/index.js" ]]; then
  check_ok "Plugin build artifact exists (${PLUGIN_PATH_ABS}/dist/index.js)"
else
  check_fail "Plugin build artifact missing (${PLUGIN_PATH_ABS}/dist/index.js)"
fi

if jq -e --arg plugin "${PLUGIN_PATH_ABS}" '.plugins.load.paths // [] | index($plugin) != null' "${CONFIG_PATH}" >/dev/null; then
  check_ok "plugins.load.paths contains plugin path"
else
  check_fail "plugins.load.paths does not include ${PLUGIN_PATH_ABS}"
fi

if jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "${CONFIG_PATH}" >/dev/null; then
  check_ok 'plugins.entries["openclaw-plugin"].enabled is true'
else
  check_fail 'plugins.entries["openclaw-plugin"].enabled must be true'
fi

if jq -e '.plugins.entries["openclaw-plugin"].config.mcpUrl | type=="string" and length>0' "${CONFIG_PATH}" >/dev/null; then
  check_ok 'openclaw-plugin config includes mcpUrl'
else
  check_fail 'openclaw-plugin config.mcpUrl missing'
fi

if jq -e '.plugins.entries["openclaw-plugin"].config.workspaceRoot | type=="string" and length>0' "${CONFIG_PATH}" >/dev/null; then
  check_ok 'openclaw-plugin config includes workspaceRoot'
else
  check_fail 'openclaw-plugin config.workspaceRoot missing'
fi

if jq -e '.plugins.entries["openclaw-plugin"].config.workspaceMount | type=="string" and length>0' "${CONFIG_PATH}" >/dev/null; then
  check_ok 'openclaw-plugin config includes workspaceMount'
else
  check_fail 'openclaw-plugin config.workspaceMount missing'
fi

if jq -e '.tools.deny // [] | index("group:openclaw") != null' "${CONFIG_PATH}" >/dev/null; then
  check_ok 'tools.deny includes "group:openclaw"'
else
  check_fail 'tools.deny must include "group:openclaw"'
fi

for tool in gk.shell.exec gk.fs.read gk.fs.write gk.net.fetch; do
  if jq -e --arg tool "${tool}" '.tools.allow // [] | index($tool) != null' "${CONFIG_PATH}" >/dev/null; then
    check_ok "tools.allow includes ${tool}"
  else
    check_fail "tools.allow missing ${tool}"
  fi
done

if [[ -z "${MCP_URL}" ]]; then
  MCP_URL="$(jq -r '.plugins.entries["openclaw-plugin"].config.mcpUrl // ""' "${CONFIG_PATH}")"
fi

if [[ -n "${MCP_URL}" ]]; then
  payload='{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"session_id":"doctor","agent_id":"doctor"}}'
  mcp_ok=0
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS -m 2 -H "Content-Type: application/json" -d "${payload}" "${MCP_URL}" >/dev/null 2>&1; then
      mcp_ok=1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO- -T 2 --header="Content-Type: application/json" --post-data "${payload}" "${MCP_URL}" >/dev/null 2>&1; then
      mcp_ok=1
    fi
  fi

  if [[ ${mcp_ok} -eq 1 ]]; then
    check_ok "MCP endpoint reachable (${MCP_URL})"
  else
    if [[ ${REQUIRE_MCP} -eq 1 ]]; then
      check_fail "MCP endpoint not reachable (${MCP_URL})"
    else
      echo "[WARN] MCP endpoint not reachable (${MCP_URL})"
    fi
  fi
fi

if [[ ${FAILURES} -gt 0 ]]; then
  echo "Hardening status: UNHEALTHY (${FAILURES} failing checks)" >&2
  exit 1
fi

echo "Hardening status: HEALTHY"
