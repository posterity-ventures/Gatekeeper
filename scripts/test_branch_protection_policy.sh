#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

STRICT_OUT="$(scripts/branch_protection_profile.sh --render --profile strict --repo example/repo --branch main)"
SOLO_OUT="$(scripts/branch_protection_profile.sh --render --profile solo --repo example/repo --branch main)"
WRAPPER_OUT="$(scripts/branch_protection_strict.sh --render --repo example/repo --branch main)"

echo "${STRICT_OUT}" | jq -e '.required_status_checks.strict == true' >/dev/null
echo "${STRICT_OUT}" | jq -e '.required_status_checks.contexts[] | select(.=="ci-fast / fast-checks")' >/dev/null
echo "${STRICT_OUT}" | jq -e '.required_status_checks.contexts[] | select(.=="ci-e2e / e2e-checks")' >/dev/null
echo "${STRICT_OUT}" | jq -e '.enforce_admins == true' >/dev/null
echo "${STRICT_OUT}" | jq -e '.required_pull_request_reviews.dismiss_stale_reviews == true' >/dev/null
echo "${STRICT_OUT}" | jq -e '.required_pull_request_reviews.required_approving_review_count == 1' >/dev/null
echo "${STRICT_OUT}" | jq -e '.allow_force_pushes == false and .allow_deletions == false' >/dev/null

echo "${SOLO_OUT}" | jq -e '.required_status_checks.strict == true' >/dev/null
echo "${SOLO_OUT}" | jq -e '.required_pull_request_reviews.required_approving_review_count == 0' >/dev/null
echo "${SOLO_OUT}" | jq -e '.required_status_checks.contexts[] | select(.=="ci-fast / fast-checks")' >/dev/null
echo "${SOLO_OUT}" | jq -e '.required_status_checks.contexts[] | select(.=="ci-e2e / e2e-checks")' >/dev/null

diff -u <(echo "${STRICT_OUT}" | jq -S .) <(echo "${WRAPPER_OUT}" | jq -S .) >/dev/null

echo "Branch protection profile payload tests passed."
