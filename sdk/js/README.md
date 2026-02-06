# @gatekeeper/sdk-js (skeleton)

Lightweight JS client for Gatekeeper MCP HTTP JSON-RPC.

This initial slice focuses on:

- `tools/list`
- `tools/call`
- `approvals/wait`
- helper flow: `callWithApproval(...)`

## Usage

```js
import { createGatekeeperClient } from "@gatekeeper/sdk-js"

const client = createGatekeeperClient({
  mcpUrl: "http://localhost:8081/mcp",
})

const tools = await client.listTools({
  sessionId: "s1",
  agentId: "a1",
})

const result = await client.callWithApproval({
  name: "fs.write",
  arguments: { path: "/workspace/hello.txt", data: "hello" },
  sessionId: "s1",
  agentId: "a1",
})
```

## Test

```bash
node --test sdk/js/index.test.js
```

## Live Contract Test

Run against a live Gatekeeper stack:

```bash
scripts/test_sdk_js_contract.sh
```

Environment overrides:

- `GK_MCP_URL` (default `http://localhost:8081/mcp`)
- `GK_API_BASE` (default `http://localhost:8080`)

## Package Dry Run

```bash
scripts/test_sdk_js_packaging.sh
```
