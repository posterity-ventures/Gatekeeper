#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <audit-jsonl-path>" >&2
  exit 2
fi

AUDIT_PATH="$1"
if [[ ! -f "${AUDIT_PATH}" ]]; then
  echo "missing audit file: ${AUDIT_PATH}" >&2
  exit 2
fi

go run ./api/cmd/auditverify --path "${AUDIT_PATH}"
