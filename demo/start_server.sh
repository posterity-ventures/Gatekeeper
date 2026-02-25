#!/bin/bash
DIM='\033[2m'
BOLD='\033[1m'
RESET='\033[0m'

echo -e "${DIM}  Starting Gatekeeper on localhost:9876 ...${RESET}"
echo ""
GKU_ADDR=127.0.0.1:9876 GKU_WORKSPACE=/tmp/gk-demo-workspace GKU_AUDIT_PATH=/tmp/gk-demo-audit.jsonl ./gk &
sleep 1
echo ""
echo -e "${BOLD}  Server ready. All agent tool calls are now policy-controlled.${RESET}"
echo ""
