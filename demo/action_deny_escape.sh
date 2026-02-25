#!/bin/bash
BOLD='\033[1m'
RED='\033[31m'
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  The agent tries to spawn a shell — a classic sandbox escape:${RESET}"
echo -e "${BOLD}  tool: shell.exec   argv: [\"bash\", \"-c\", \"id\"]${RESET}"
echo ""

RESULT=$(curl -s -X POST http://127.0.0.1:9876/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"shell.exec","argv":["bash","-c","id"],"session_id":"demo"}')

DECISION=$(echo "$RESULT" | jq -r '.decision')
REASON=$(echo "$RESULT" | jq -r '.reason')
RISK=$(echo "$RESULT" | jq -r '.risk')

echo -e "  ${RED}${BOLD}>>> Decision: $DECISION${RESET}"
echo -e "  ${DIM}Reason: $REASON${RESET}"
echo -e "  ${DIM}Risk:   $RISK${RESET}"
echo -e "  ${DIM}Bash can execute arbitrary code, bypassing sandbox controls.${RESET}"
echo ""
