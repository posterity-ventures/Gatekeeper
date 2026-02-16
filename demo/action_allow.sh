#!/bin/bash
BOLD='\033[1m'
GREEN='\033[32m'
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  The agent wants to run a safe command:${RESET}"
echo -e "${BOLD}  tool: shell.exec   argv: [\"ls\", \"-la\"]${RESET}"
echo ""

RESULT=$(curl -s -X POST http://127.0.0.1:9876/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.exec","argv":["ls","-la"],"session_id":"demo"}')

DECISION=$(echo "$RESULT" | jq -r '.decision')
REASON=$(echo "$RESULT" | jq -r '.reason')

echo -e "  ${GREEN}${BOLD}>>> Decision: $DECISION${RESET}"
echo -e "  ${DIM}Reason: $REASON${RESET}"
echo -e "  ${DIM}The command executed instantly — no user interruption needed.${RESET}"
echo ""
