#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

OUT="$(cd sdk/js && npm run pack:dry-run --silent)"

echo "${OUT}" | jq -e '.[0].name == "@gatekeeper/sdk-js"' >/dev/null
echo "${OUT}" | jq -e '.[0].version == "0.1.0"' >/dev/null
echo "${OUT}" | jq -e '.[0].files[] | select(.path=="index.js")' >/dev/null
echo "${OUT}" | jq -e '.[0].files[] | select(.path=="README.md")' >/dev/null
echo "${OUT}" | jq -e '.[0].files[] | select(.path=="CHANGELOG.md")' >/dev/null

echo "SDK JS packaging dry-run test passed."
