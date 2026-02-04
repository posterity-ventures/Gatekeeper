#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

go mod tidy
go mod vendor

if ! git diff --exit-code >/dev/null; then
  echo "vendor is out of date. Run: go mod tidy && go mod vendor" >&2
  exit 1
fi

echo "vendor is clean."
