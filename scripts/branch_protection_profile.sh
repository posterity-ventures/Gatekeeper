#!/usr/bin/env bash
set -euo pipefail

MODE="render"
REPO=""
BRANCH="main"
PROFILE="solo"

CHECKS=(
  "ci-fast / fast-checks"
  "ci-e2e / e2e-checks"
)

usage() {
  cat <<'USAGE'
Usage: scripts/branch_protection_profile.sh [options]

Modes (choose one):
  --render            Print desired branch protection payload JSON (default)
  --verify            Verify GitHub branch protection settings match selected profile
  --apply             Apply selected branch protection profile via GitHub API

Options:
  --profile NAME      Policy profile: solo|strict (default: solo)
  --repo OWNER/REPO   GitHub repo (default: infer from origin remote)
  --branch NAME       Branch to protect (default: main)
  -h, --help          Show help

Profiles:
  solo    required approvals = 0, strict required checks enforced
  strict  required approvals = 1, strict required checks enforced
USAGE
}

infer_repo() {
  local url
  url="$(git remote get-url origin 2>/dev/null || true)"
  if [[ -z "${url}" ]]; then
    return 1
  fi
  echo "${url}" | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##'
}

required_approval_count() {
  case "${PROFILE}" in
    solo) echo 0 ;;
    strict) echo 1 ;;
    *)
      echo "Unsupported profile: ${PROFILE}" >&2
      exit 1
      ;;
  esac
}

desired_payload() {
  local approval_count
  approval_count="$(required_approval_count)"

  jq -n \
    --arg c1 "${CHECKS[0]}" \
    --arg c2 "${CHECKS[1]}" \
    --argjson approvals "${approval_count}" \
    '{
      required_status_checks: {
        strict: true,
        contexts: [$c1, $c2]
      },
      enforce_admins: true,
      required_pull_request_reviews: {
        dismiss_stale_reviews: true,
        required_approving_review_count: $approvals
      },
      restrictions: null,
      required_linear_history: true,
      allow_force_pushes: false,
      allow_deletions: false,
      block_creations: false,
      required_conversation_resolution: true,
      lock_branch: false,
      allow_fork_syncing: false
    }'
}

require_gh() {
  if ! command -v gh >/dev/null 2>&1; then
    echo "gh CLI is required for ${MODE} mode." >&2
    exit 1
  fi
}

verify_policy() {
  local current failures expected_approvals
  failures=0
  expected_approvals="$(required_approval_count)"
  current="$(gh api -H "Accept: application/vnd.github+json" "repos/${REPO}/branches/${BRANCH}/protection" 2>/dev/null || true)"

  if [[ -z "${current}" ]]; then
    echo "[FAIL] Unable to read branch protection for ${REPO}:${BRANCH}" >&2
    return 1
  fi

  if echo "${current}" | jq -e '.required_status_checks.strict == true' >/dev/null; then
    echo "[OK] required_status_checks.strict is true"
  else
    echo "[FAIL] required_status_checks.strict must be true" >&2
    failures=$((failures + 1))
  fi

  for ctx in "${CHECKS[@]}"; do
    if echo "${current}" | jq -e --arg ctx "${ctx}" '.required_status_checks.contexts // [] | index($ctx) != null' >/dev/null; then
      echo "[OK] required check present: ${ctx}"
    else
      echo "[FAIL] missing required check: ${ctx}" >&2
      failures=$((failures + 1))
    fi
  done

  if echo "${current}" | jq -e --argjson expected "${expected_approvals}" '.required_pull_request_reviews.required_approving_review_count == $expected' >/dev/null; then
    echo "[OK] approving review count matches profile (${PROFILE})"
  else
    echo "[FAIL] required_approving_review_count does not match profile (${PROFILE})" >&2
    failures=$((failures + 1))
  fi

  if echo "${current}" | jq -e '.required_pull_request_reviews.dismiss_stale_reviews == true' >/dev/null; then
    echo "[OK] stale approvals are dismissed"
  else
    echo "[FAIL] dismiss_stale_reviews must be true" >&2
    failures=$((failures + 1))
  fi

  if echo "${current}" | jq -e '.enforce_admins.enabled == true' >/dev/null; then
    echo "[OK] admins are included"
  else
    echo "[FAIL] enforce_admins.enabled must be true" >&2
    failures=$((failures + 1))
  fi

  if echo "${current}" | jq -e '.allow_force_pushes.enabled == false and .allow_deletions.enabled == false' >/dev/null; then
    echo "[OK] force pushes and deletions are blocked"
  else
    echo "[FAIL] force pushes/deletions must be blocked" >&2
    failures=$((failures + 1))
  fi

  if [[ ${failures} -gt 0 ]]; then
    echo "Branch protection profile status (${PROFILE}): NON_COMPLIANT (${failures} failures)" >&2
    return 1
  fi

  echo "Branch protection profile status (${PROFILE}): COMPLIANT"
  return 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --render)
      MODE="render"
      shift
      ;;
    --verify)
      MODE="verify"
      shift
      ;;
    --apply)
      MODE="apply"
      shift
      ;;
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --repo)
      REPO="$2"
      shift 2
      ;;
    --branch)
      BRANCH="$2"
      shift 2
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

if [[ -z "${REPO}" ]]; then
  REPO="$(infer_repo || true)"
fi

if [[ -z "${REPO}" ]]; then
  echo "Unable to infer repository. Provide --repo OWNER/REPO." >&2
  exit 1
fi

case "${MODE}" in
  render)
    desired_payload
    ;;
  verify)
    require_gh
    verify_policy
    ;;
  apply)
    require_gh
    desired_payload | gh api \
      -X PUT \
      -H "Accept: application/vnd.github+json" \
      "repos/${REPO}/branches/${BRANCH}/protection" \
      --input - >/dev/null
    verify_policy
    ;;
  *)
    echo "Unsupported mode: ${MODE}" >&2
    exit 1
    ;;
esac
