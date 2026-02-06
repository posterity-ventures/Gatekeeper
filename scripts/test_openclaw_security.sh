#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

check_config() {
  local file="$1"
  if [[ ! -f "$file" ]]; then
    echo "missing config: $file" >&2
    exit 1
  fi

  if ! jq -e '.tools.deny[] | select(. == "group:openclaw")' "$file" >/dev/null; then
    echo "expected tools.deny to include group:openclaw in $file" >&2
    exit 1
  fi

  if ! jq -e '.tools.allow[] | select(startswith("gk."))' "$file" >/dev/null; then
    echo "expected tools.allow to include gk.* tools in $file" >&2
    exit 1
  fi

  if ! jq -e '.plugins.load.paths | arrays and length > 0' "$file" >/dev/null; then
    echo "expected plugins.load.paths to include at least one path in $file" >&2
    exit 1
  fi

  if ! jq -e '.plugins.entries["openclaw-plugin"].enabled == true' "$file" >/dev/null; then
    echo "expected plugins.entries[\"openclaw-plugin\"].enabled == true in $file" >&2
    exit 1
  fi
}

check_config "${ROOT_DIR}/openclaw-config/local.json"
check_config "${ROOT_DIR}/openclaw-config/docker.json"

echo "OpenClaw tool policy checks passed."
