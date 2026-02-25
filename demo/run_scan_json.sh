#!/bin/bash
DIM='\033[2m'
RESET='\033[0m'

echo -e "${DIM}  Same scan, structured JSON — ready for CI/CD pipelines:${RESET}"
echo ""
./gk scan --json /tmp/gk-demo-workspace | jq '{score, grade, critical: [.findings[] | select(.severity=="CRITICAL") | .title]}'
