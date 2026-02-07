#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "[ci-e2e] scripts/test_sdk_js_contract.sh"
scripts/test_sdk_js_contract.sh

echo "[ci-e2e] scripts/test_openclaw_first_run.sh"
scripts/test_openclaw_first_run.sh

echo "[ci-e2e] scripts/test_gatekeeper_doctor.sh"
scripts/test_gatekeeper_doctor.sh

echo "[ci-e2e] scripts/test_openclaw_security.sh"
scripts/test_openclaw_security.sh

echo "[ci-e2e] scripts/test_mcp_integration.sh"
scripts/test_mcp_integration.sh

echo "[ci-e2e] scripts/test_reference_agent_trifecta_e2e.sh"
scripts/test_reference_agent_trifecta_e2e.sh

echo "[ci-e2e] scripts/test_net_fetch_policy.sh"
scripts/test_net_fetch_policy.sh

echo "[ci-e2e] scripts/test_egress_drift_failclosed.sh"
scripts/test_egress_drift_failclosed.sh

echo "[ci-e2e] PASS"
