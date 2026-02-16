# Integrating Aider with Gatekeeper

Aider does not currently support MCP, so it connects to Gatekeeper via the REST API. You can use a wrapper script to route Aider's tool calls through Gatekeeper.

## Quickstart

### Step 1: Start Gatekeeper

```bash
gatekeeper run --agent aider --workspace /path/to/your/project
```

Gatekeeper prints the REST API endpoint and usage examples.

### Step 2: Submit actions via the REST API

```bash
curl -X POST http://127.0.0.1:<PORT>/v1/actions/submit \
  -H 'Content-Type: application/json' \
  -d '{
    "tool": "shell.exec",
    "argv": ["npm", "test"],
    "session_id": "aider-session"
  }'
```

## Example Wrapper Script

Save this as `gk-exec.sh` and use it to wrap commands through Gatekeeper:

```bash
#!/bin/bash
# gk-exec.sh — Execute a command through Gatekeeper policy
# Usage: ./gk-exec.sh <command> [args...]

GK_PORT="${GK_PORT:-8080}"
GK_SESSION="${GK_SESSION:-aider-$$}"
GK_URL="http://127.0.0.1:${GK_PORT}/v1/actions/submit"

# Build the argv JSON array
ARGV_JSON=$(printf '%s\n' "$@" | jq -R . | jq -s .)

RESPONSE=$(curl -s -X POST "$GK_URL" \
  -H 'Content-Type: application/json' \
  -d "{\"tool\":\"shell.exec\",\"argv\":${ARGV_JSON},\"session_id\":\"${GK_SESSION}\"}")

DECISION=$(echo "$RESPONSE" | jq -r '.decision')

case "$DECISION" in
  ALLOW)
    echo "$RESPONSE" | jq -r '.result.stdout // empty'
    echo "$RESPONSE" | jq -r '.result.stderr // empty' >&2
    ;;
  ASK)
    APPROVAL_ID=$(echo "$RESPONSE" | jq -r '.approval_id')
    echo "Action requires approval. Approval ID: $APPROVAL_ID" >&2
    echo "Approve at: http://127.0.0.1:${GK_PORT}/ui/" >&2
    # Poll for approval
    while true; do
      STATUS=$(curl -s "http://127.0.0.1:${GK_PORT}/v1/approvals/${APPROVAL_ID}" | jq -r '.status')
      case "$STATUS" in
        approved) echo "Approved. Re-submit to execute." >&2; break ;;
        denied)   echo "Denied." >&2; exit 1 ;;
        *)        sleep 2 ;;
      esac
    done
    ;;
  DENY|BLOCKED)
    REASON=$(echo "$RESPONSE" | jq -r '.reason // "blocked by policy"')
    echo "DENIED: $REASON" >&2
    exit 1
    ;;
esac
```

Make it executable:

```bash
chmod +x gk-exec.sh
```

Usage:

```bash
./gk-exec.sh ls -la
./gk-exec.sh npm test
./gk-exec.sh git diff
```

## REST API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/actions/submit` | POST | Submit an action for policy evaluation |
| `/v1/approvals/pending` | GET | List pending approvals |
| `/v1/approvals/{id}/approve` | POST | Approve a pending action |
| `/v1/approvals/{id}/deny` | POST | Deny a pending action |
| `/healthz` | GET | Health check |

## Using Profiles

```bash
gatekeeper run --agent aider --profile develop --workspace /path/to/project
```

## Future MCP Support

When Aider adds MCP support, you'll be able to connect directly to `http://127.0.0.1:<PORT>/mcp` without a wrapper script.
