#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CONFIG_PATH="${TMP_DIR}/openclaw.json"
WORKSPACE_ROOT="${TMP_DIR}/workspace"
mkdir -p "${WORKSPACE_ROOT}"
echo '{}' > "${CONFIG_PATH}"

PLUGIN_PATH="${ROOT_DIR}/openclaw-plugin"

scripts/openclaw_harden_setup.sh \
  --config "${CONFIG_PATH}" \
  --workspace-root "${WORKSPACE_ROOT}" \
  --plugin-path "${PLUGIN_PATH}" \
  --mcp-url "http://localhost:8081/mcp" \
  --approval-timeout-seconds 45 \
  --no-backup

jq -e --arg plugin "$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${PLUGIN_PATH}")" '.plugins.load.paths | index($plugin) != null' "${CONFIG_PATH}" >/dev/null
jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "${CONFIG_PATH}" >/dev/null
jq -e '.plugins.entries["openclaw-plugin"].config.approvalTimeoutSeconds == "45"' "${CONFIG_PATH}" >/dev/null
jq -e '.tools.deny | index("group:openclaw") != null' "${CONFIG_PATH}" >/dev/null
jq -e '.tools.allow | index("gk.net.fetch") != null' "${CONFIG_PATH}" >/dev/null

scripts/openclaw_harden_doctor.sh \
  --config "${CONFIG_PATH}" \
  --plugin-path "${PLUGIN_PATH}"

# Negative-path validation for doctor
jq 'del(.tools.deny)' "${CONFIG_PATH}" > "${CONFIG_PATH}.tmp"
mv "${CONFIG_PATH}.tmp" "${CONFIG_PATH}"

if scripts/openclaw_harden_doctor.sh --config "${CONFIG_PATH}" --plugin-path "${PLUGIN_PATH}" >/dev/null 2>&1; then
  echo "doctor should have failed when tools.deny was removed" >&2
  exit 1
fi

echo "OpenClaw local hardening setup/doctor test passed."
