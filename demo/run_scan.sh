#!/bin/bash
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  Scanning workspace at /tmp/gk-demo-workspace ...${RESET}"
echo ""
./gk scan /tmp/gk-demo-workspace
