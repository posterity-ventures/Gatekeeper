#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

WORKSPACE_DIR="${TMP_DIR}/workspace"
CONFIG_PATH="${TMP_DIR}/openclaw.json"
mkdir -p "${WORKSPACE_DIR}"
echo '{}' > "${CONFIG_PATH}"

OUT_FILE="${TMP_DIR}/bootstrap.out"

scripts/gatekeeper_bootstrap.sh \
  --dry-run \
  --non-interactive \
  --workspace-root "${WORKSPACE_DIR}" \
  --openclaw-config "${CONFIG_PATH}" > "${OUT_FILE}"

grep -q "\[DRY-RUN\] docker compose" "${OUT_FILE}"
grep -q "\[DRY-RUN\] scripts/openclaw_harden_setup.sh" "${OUT_FILE}"
grep -q "\[DRY-RUN\] scripts/gatekeeper_doctor.sh" "${OUT_FILE}"
grep -q "Bootstrap complete." "${OUT_FILE}"

echo "Gatekeeper bootstrap dry-run test passed."
