#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SECRET="$(openssl rand -base64 32 | tr -d '\n')"
EGRESS_SECRET="$(openssl rand -base64 32 | tr -d '\n')"

{
  echo "GK_ENV=dev"
  echo "GK_RUNNER_SHARED_SECRET=$SECRET"
  echo "GK_EGRESS_SHARED_SECRET=$EGRESS_SECRET"
} > "$ROOT_DIR/.env"

echo "Wrote $ROOT_DIR/.env"
echo "Run: docker compose up --build"
