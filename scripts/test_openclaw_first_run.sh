#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
CONFIG_PATH="${TMP_DIR}/openclaw.json"

cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

scripts/openclaw_first_run.sh \
  --config "${CONFIG_PATH}" \
  --workspace-root "${ROOT_DIR}" \
  --no-build

jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "${CONFIG_PATH}" >/dev/null
jq -e '.tools.deny // [] | index("group:openclaw") != null' "${CONFIG_PATH}" >/dev/null
jq -e '.tools.allow // [] | index("gk.net.fetch") != null' "${CONFIG_PATH}" >/dev/null

echo "OpenClaw first-run onboarding test passed."
