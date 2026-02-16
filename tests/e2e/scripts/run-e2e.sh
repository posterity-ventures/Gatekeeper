#!/usr/bin/env bash
# E2E test runner for Gatekeeper
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

cd "$PROJECT_ROOT"

MODE="${1:-all}"

case "$MODE" in
  smoke)
    echo "Running smoke tests..."
    npx playwright test --grep "@smoke" "$@"
    ;;
  flow|flows)
    echo "Running flow tests..."
    npx playwright test --grep "@flow" "$@"
    ;;
  edge)
    echo "Running edge-case tests..."
    npx playwright test --grep "@edge" "$@"
    ;;
  all)
    echo "Running all E2E tests..."
    npx playwright test
    ;;
  debug)
    echo "Running tests in debug mode..."
    PWDEBUG=1 npx playwright test --headed "${@:2}"
    ;;
  report)
    echo "Opening test report..."
    npx playwright show-report
    ;;
  *)
    echo "Usage: $0 {smoke|flow|edge|all|debug|report}"
    exit 1
    ;;
esac
