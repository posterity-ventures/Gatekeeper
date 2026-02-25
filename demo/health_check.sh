#!/bin/bash
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  Checking server health and active protections:${RESET}"
echo ""
curl -s http://127.0.0.1:9876/healthz | jq .
echo ""
