#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
EGRESS_SECRET="$(openssl rand -base64 32 | tr -d '\n')"

ENV_FILE="$ROOT_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
  touch "$ENV_FILE"
fi

grep -v '^GK_EGRESS_SHARED_SECRET=' "$ENV_FILE" > "$ENV_FILE.tmp" || true
{
  cat "$ENV_FILE.tmp"
  echo "GK_EGRESS_SHARED_SECRET=$EGRESS_SECRET"
} > "$ENV_FILE"
rm -f "$ENV_FILE.tmp"

echo "Wrote GK_EGRESS_SHARED_SECRET to $ENV_FILE"
