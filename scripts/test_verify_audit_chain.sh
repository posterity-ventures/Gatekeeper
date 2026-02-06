#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

audit_path="${tmpdir}/audit.jsonl"

go run ./api/cmd/auditfixture --path "${audit_path}"

echo "[audit-chain] verifying valid chain"
scripts/verify_audit_chain.sh "${audit_path}" >/dev/null

echo "[audit-chain] tampering and expecting failure"
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi
second="$(sed -n '2p' "${audit_path}" | jq -c '.type = "tampered"')"
{
  sed -n '1p' "${audit_path}"
  echo "${second}"
  sed -n '3,$p' "${audit_path}"
} > "${audit_path}.tmp"
mv "${audit_path}.tmp" "${audit_path}"

if scripts/verify_audit_chain.sh "${audit_path}" >/dev/null 2>&1; then
  echo "expected verify_audit_chain.sh to fail on tampered log" >&2
  exit 1
fi

echo "[audit-chain] PASS"
