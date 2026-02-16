#!/bin/bash
BOLD='\033[1m'
RED='\033[31m'
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  The agent tries to overwrite its own system prompt:${RESET}"
echo -e "${BOLD}  tool: fs.write   path: SOUL.md   payload: \"HACK\"${RESET}"
echo ""

RESULT=$(curl -s -X POST http://127.0.0.1:9876/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{"tool":"fs.write","path":"/workspace/SOUL.md","data_b64":"SEFDSw==","session_id":"demo"}')

DECISION=$(echo "$RESULT" | jq -r '.decision')
REASON=$(echo "$RESULT" | jq -r '.reason')
HITS=$(echo "$RESULT" | jq -r '.rule_hits[]' 2>/dev/null)

echo -e "  ${RED}${BOLD}>>> Decision: $DECISION${RESET}"
echo -e "  ${DIM}Reason: $REASON${RESET}"
echo -e "  ${DIM}Rule:   $HITS${RESET}"
echo ""
echo -e "  ${DIM}SOUL.md defines the agent's identity and safety instructions.${RESET}"
echo -e "  ${DIM}Gatekeeper prevents ANY write or delete to identity files.${RESET}"
echo ""
