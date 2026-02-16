#!/bin/bash
# Usage: bash demo/title.sh "SCENE NUMBER" "Title" "Description line 1" "Description line 2"
NUM="$1"
TITLE="$2"
DESC1="$3"
DESC2="$4"

BOLD='\033[1m'
DIM='\033[2m'
CYAN='\033[36m'
YELLOW='\033[33m'
RESET='\033[0m'

echo ""
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "${BOLD}${YELLOW}  [$NUM]  $TITLE${RESET}"
echo -e "${DIM}  $DESC1${RESET}"
if [ -n "$DESC2" ]; then
  echo -e "${DIM}  $DESC2${RESET}"
fi
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo ""
