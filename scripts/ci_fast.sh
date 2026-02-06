#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "[ci-fast] go test ./..."
go test ./...

echo "[ci-fast] node --test sdk/js/index.test.js"
node --test sdk/js/index.test.js

echo "[ci-fast] scripts/test_sdk_js_packaging.sh"
scripts/test_sdk_js_packaging.sh

echo "[ci-fast] scripts/test_branch_protection_policy.sh"
scripts/test_branch_protection_policy.sh

echo "[ci-fast] scripts/test_gatekeeper_bootstrap.sh"
scripts/test_gatekeeper_bootstrap.sh

echo "[ci-fast] scripts/test_preview_sdk_install.sh"
scripts/test_preview_sdk_install.sh

echo "[ci-fast] scripts/test_verify_audit_chain.sh"
scripts/test_verify_audit_chain.sh

echo "[ci-fast] PASS"
