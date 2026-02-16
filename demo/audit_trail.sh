#!/bin/bash
BOLD='\033[1m'
DIM='\033[2m'
CYAN='\033[36m'
GREEN='\033[32m'
RED='\033[31m'
RESET='\033[0m'

echo -e "${DIM}  Every action is logged to a tamper-proof audit trail:${RESET}"
echo ""

curl -s 'http://127.0.0.1:9876/v1/audit/tail?n=4' | while IFS= read -r line; do
  DECISION=$(echo "$line" | jq -r '.decision // empty' 2>/dev/null)
  TOOL=$(echo "$line" | jq -r '.action.tool // empty' 2>/dev/null)
  if [ -n "$DECISION" ] && [ -n "$TOOL" ]; then
    if [ "$DECISION" = "ALLOW" ]; then
      COLOR="$GREEN"
    else
      COLOR="$RED"
    fi
    printf "  ${COLOR}%-6s${RESET} ${BOLD}%-14s${RESET}\n" "$DECISION" "$TOOL"
  fi
done

echo ""
echo -e "${DIM}  Exportable via API: GET /v1/audit/export, /v1/audit/tail${RESET}"
echo -e "${DIM}  Chain-verified: GET /v1/audit/verify${RESET}"
echo ""
