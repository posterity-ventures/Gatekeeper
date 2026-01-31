#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
docker compose up -d --build
GK_TEST_SUITE=anton docker compose run --rm reference-agent
echo "Anton suite test complete."
