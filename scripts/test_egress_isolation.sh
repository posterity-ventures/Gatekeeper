#!/usr/bin/env bash
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT="$(basename "$ROOT_DIR" | tr '[:upper:]' '[:lower:]')"
AGENT_NET="${PROJECT}_gk_agent_net"

docker compose up -d --build

echo "==> Egress check: agent network should not reach internet"
if docker run --rm --network "$AGENT_NET" busybox wget -qO- --no-check-certificate https://example.com >/dev/null 2>&1; then
  echo "FAIL: agent network unexpectedly reached example.com" >&2
  exit 1
fi

echo "==> Egress check: egress-proxy should reach internet"
if ! docker compose exec -T egress-proxy wget -qO- --no-check-certificate https://example.com >/dev/null 2>&1; then
  echo "FAIL: egress-proxy failed to reach example.com" >&2
  exit 1
fi

echo "Egress isolation test complete."
