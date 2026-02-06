#!/usr/bin/env bash
set -euo pipefail

# Backward-compatible wrapper that delegates strict-mode behavior
# to the profile-aware branch protection policy script.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/branch_protection_profile.sh" --profile strict "$@"
