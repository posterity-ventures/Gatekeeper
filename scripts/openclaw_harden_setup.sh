#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CONFIG_PATH="${OPENCLAW_CONFIG_PATH:-${HOME}/.openclaw/openclaw.json}"
WORKSPACE_ROOT="${GK_WORKSPACE:-$PWD}"
WORKSPACE_MOUNT="/workspace"
MCP_URL="${GK_MCP_URL:-http://localhost:8081/mcp}"
PLUGIN_PATH="${ROOT_DIR}/openclaw-plugin"
APPROVAL_TIMEOUT_SECONDS="60"
DRY_RUN=0
DO_BACKUP=1

usage() {
  cat <<'EOF'
Usage: scripts/openclaw_harden_setup.sh [options]

Options:
  --config PATH                    OpenClaw config path (default: $OPENCLAW_CONFIG_PATH or ~/.openclaw/openclaw.json)
  --workspace-root PATH            Workspace root mounted to runner (default: $GK_WORKSPACE or current directory)
  --workspace-mount PATH           Runner workspace mount (default: /workspace)
  --mcp-url URL                    Gatekeeper MCP URL (default: http://localhost:8081/mcp)
  --plugin-path PATH               Gatekeeper OpenClaw plugin path (default: ./openclaw-plugin)
  --approval-timeout-seconds NUM   Approval wait timeout (default: 60)
  --dry-run                        Print rendered config instead of writing
  --no-backup                      Skip backup copy before writing
  -h, --help                       Show help
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

ensure_plugin_build() {
  if [[ -f "${PLUGIN_PATH}/dist/index.js" ]]; then
    return 0
  fi
  if ! command -v npm >/dev/null 2>&1; then
    echo "openclaw-plugin build artifact missing (${PLUGIN_PATH}/dist/index.js) and npm is unavailable." >&2
    exit 1
  fi
  npm --prefix "${PLUGIN_PATH}" install --no-package-lock >/dev/null
  npm --prefix "${PLUGIN_PATH}" run build >/dev/null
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
    --workspace-mount)
      WORKSPACE_MOUNT="$2"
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
    --approval-timeout-seconds)
      APPROVAL_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --no-backup)
      DO_BACKUP=0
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

require_cmd jq
require_cmd python3

if [[ ! -d "${PLUGIN_PATH}" ]]; then
  echo "Plugin path not found: ${PLUGIN_PATH}" >&2
  exit 1
fi
if [[ ! -f "${PLUGIN_PATH}/openclaw.plugin.json" ]]; then
  echo "Plugin manifest not found at ${PLUGIN_PATH}/openclaw.plugin.json" >&2
  exit 1
fi
ensure_plugin_build

PLUGIN_PATH_ABS="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${PLUGIN_PATH}")"
WORKSPACE_ROOT_ABS="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${WORKSPACE_ROOT}")"

if [[ ! "${APPROVAL_TIMEOUT_SECONDS}" =~ ^[0-9]+$ ]]; then
  echo "--approval-timeout-seconds must be an integer" >&2
  exit 1
fi

mkdir -p "$(dirname "${CONFIG_PATH}")"
if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo '{}' > "${CONFIG_PATH}"
fi

if [[ ${DO_BACKUP} -eq 1 && ${DRY_RUN} -eq 0 ]]; then
  BACKUP_PATH="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  cp "${CONFIG_PATH}" "${BACKUP_PATH}"
  echo "Backup created: ${BACKUP_PATH}"
fi

TMP_OUT="$(mktemp)"
jq \
  --arg plugin_path "${PLUGIN_PATH_ABS}" \
  --arg mcp_url "${MCP_URL}" \
  --arg workspace_root "${WORKSPACE_ROOT_ABS}" \
  --arg workspace_mount "${WORKSPACE_MOUNT}" \
  --arg approval_timeout "${APPROVAL_TIMEOUT_SECONDS}" \
  '
  .plugins = (.plugins // {}) |
  .plugins.load = (.plugins.load // {}) |
  .plugins.load.paths = (((.plugins.load.paths // []) + [$plugin_path]) | map(select(type=="string" and length>0)) | unique) |
  .plugins.entries = (.plugins.entries // {}) |
  .plugins.entries["openclaw-plugin"] = {
    "enabled": true,
    "config": {
      "mcpUrl": $mcp_url,
      "workspaceRoot": $workspace_root,
      "workspaceMount": $workspace_mount,
      "approvalTimeoutSeconds": $approval_timeout
    }
  } |
  .tools = (.tools // {}) |
  .tools.deny = (((.tools.deny // []) + ["group:openclaw"]) | map(select(type=="string")) | unique) |
  .tools.allow = (((.tools.allow // []) + ["gk.shell.exec","gk.fs.read","gk.fs.write","gk.net.fetch"]) | map(select(type=="string")) | unique)
  ' "${CONFIG_PATH}" > "${TMP_OUT}"

if [[ ${DRY_RUN} -eq 1 ]]; then
  cat "${TMP_OUT}"
  rm -f "${TMP_OUT}"
  exit 0
fi

mv "${TMP_OUT}" "${CONFIG_PATH}"
echo "OpenClaw hardening config applied to: ${CONFIG_PATH}"
echo "Next: scripts/openclaw_harden_doctor.sh --config \"${CONFIG_PATH}\" --plugin-path \"${PLUGIN_PATH_ABS}\""
