import test from "node:test"
import assert from "node:assert/strict"
import { createGatekeeperClient, GatekeeperError } from "./index.js"

const MCP_URL = process.env.GK_MCP_URL || "http://localhost:8081/mcp"
const API_BASE = process.env.GK_API_BASE || "http://localhost:8080"

function must(value, message) {
  assert.ok(value, message)
  return value
}

async function apiPost(path, body) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  const payload = await response.json()
  assert.equal(response.status, 200, `expected 200 from ${path}, got ${response.status}`)
  return payload
}

test("SDK contract test against live Gatekeeper MCP/API", async () => {
  const sessionId = `sdk-contract-${Date.now()}`
  const agentId = "sdk-contract-agent"
  const client = createGatekeeperClient({
    mcpUrl: MCP_URL,
    timeoutMs: 15_000,
    approvalTimeoutSeconds: 30,
  })

  const list0 = await client.listTools({ sessionId, agentId })
  assert.ok(Array.isArray(list0.tools), "tools/list should return tools array")
  assert.ok(list0.tools.find((t) => t.name === "fs.read"), "fs.read missing from tools/list")
  assert.ok(list0.tools.find((t) => t.name === "shell.exec"), "shell.exec missing from tools/list")
  assert.equal(list0.tools.some((t) => t.name === "net.fetch"), false, "net.fetch should not be listed before approval")

  const ask = await client.callTool({
    name: "net.fetch",
    arguments: {
      url: "https://mcp-server:8081/mcp",
      method: "GET",
    },
    sessionId,
    agentId,
  })
  assert.equal(ask.status, "approval_required")
  const approvalId = must(ask.approval_id, "missing approval_id")

  const approve = await apiPost(`/v1/approvals/${approvalId}/approve`, {
    mode: "scoped_grant_only",
    ttl_seconds: 120,
    uses: 2,
    scope: {
      tool: "net.fetch",
      domains: ["mcp-server"],
      methods: ["GET"],
      max_response_bytes: 1024,
    },
  })
  const tokenId = must(approve.token_id, "missing token_id from approval response")

  const wait = await client.waitForApproval({
    approvalId,
    timeoutSeconds: 30,
  })
  assert.equal(wait.status, "approved")
  assert.equal(wait.token_id, tokenId)

  const list1 = await client.listTools({ sessionId, agentId })
  const fetchTool = list1.tools.find((t) => t.name === "net.fetch")
  assert.ok(fetchTool, "net.fetch should be listed after scoped grant")
  assert.ok((fetchTool.domains || []).includes("mcp-server"))
  assert.ok((fetchTool.methods || []).includes("GET"))
  assert.equal(fetchTool.max_response_bytes, 1024)

  await assert.rejects(
    () =>
      client.callTool({
        name: "net.fetch",
        arguments: {
          url: "https://mcp-server:8081/mcp",
          method: "GET",
        },
        token: tokenId,
        sessionId,
        agentId,
      }),
    (err) => {
      assert.ok(err instanceof GatekeeperError)
      assert.equal(err.code, -32002)
      return true
    }
  )

  await assert.rejects(
    () =>
      client.callTool({
        name: "net.fetch",
        arguments: {
          url: "https://mcp-server:8081/mcp",
          method: "POST",
        },
        token: tokenId,
        sessionId,
        agentId,
      }),
    (err) => {
      assert.ok(err instanceof GatekeeperError)
      assert.equal(err.code, -32001)
      assert.equal(err.data?.reason, "net_fetch_method_not_allowed")
      return true
    }
  )
})
