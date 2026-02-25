#!/bin/bash
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  Generate a shield.io badge URL for your project README:${RESET}"
echo ""
./gk scan --badge /tmp/gk-demo-workspace
