import test from "node:test"
import assert from "node:assert/strict"
import {
  ApprovalTimeoutError,
  GatekeeperError,
  createGatekeeperClient,
} from "./index.js"

function makeFetch(responses) {
  let index = 0
  return async (_url, req) => {
    const body = JSON.parse(req.body)
    const next = responses[index]
    index += 1
    if (!next) {
      throw new Error(`No mocked response for request #${index} (${body.method})`)
    }
    if (typeof next.assert === "function") {
      next.assert(body)
    }
    return {
      ok: next.ok ?? true,
      status: next.status ?? 200,
      async text() {
        return JSON.stringify(next.payload)
      },
    }
  }
}

test("listTools returns shaped tool list", async () => {
  const fetchImpl = makeFetch([
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        result: {
          tools: [
            { name: "fs.read", risk: "SAFE" },
            { name: "shell.exec", risk: "SAFE" },
          ],
        },
      },
      assert: (body) => {
        assert.equal(body.method, "tools/list")
        assert.equal(body.params.session_id, "s1")
      },
    },
  ])
  const client = createGatekeeperClient({ mcpUrl: "http://local/mcp", fetchImpl })
  const result = await client.listTools({ sessionId: "s1", agentId: "a1" })
  assert.equal(result.tools.length, 2)
  assert.equal(result.tools[0].name, "fs.read")
})

test("callWithApproval runs approval wait then retries with token", async () => {
  const fetchImpl = makeFetch([
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "approval_required",
          approval_id: "appr_1",
        },
      },
      assert: (body) => {
        assert.equal(body.method, "tools/call")
        assert.equal(body.params.token, undefined)
      },
    },
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "approved",
          token_id: "tok_1",
        },
      },
      assert: (body) => {
        assert.equal(body.method, "approvals/wait")
        assert.equal(body.params.approval_id, "appr_1")
      },
    },
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "success",
          bytes: 12,
        },
      },
      assert: (body) => {
        assert.equal(body.method, "tools/call")
        assert.equal(body.params.token, "tok_1")
      },
    },
  ])

  const client = createGatekeeperClient({ mcpUrl: "http://local/mcp", fetchImpl })
  const out = await client.callWithApproval({
    name: "fs.write",
    arguments: { path: "/workspace/x.txt", data: "hi" },
    sessionId: "s1",
    agentId: "a1",
  })
  assert.equal(out.approvalId, "appr_1")
  assert.equal(out.tokenId, "tok_1")
  assert.equal(out.result.status, "success")
})

test("callTool throws GatekeeperError for action_denied", async () => {
  const fetchImpl = makeFetch([
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        error: {
          code: -32001,
          message: "action_denied",
          data: { reason: "net_fetch_method_not_allowed" },
        },
      },
    },
  ])
  const client = createGatekeeperClient({ mcpUrl: "http://local/mcp", fetchImpl })
  await assert.rejects(
    () =>
      client.callTool({
        name: "net.fetch",
        arguments: { url: "https://example.com", method: "POST" },
        sessionId: "s1",
        agentId: "a1",
      }),
    (err) => {
      assert.ok(err instanceof GatekeeperError)
      assert.equal(err.code, -32001)
      assert.equal(err.data.reason, "net_fetch_method_not_allowed")
      return true
    }
  )
})

test("waitForApproval throws ApprovalTimeoutError on timeout", async () => {
  const fetchImpl = makeFetch([
    {
      payload: {
        jsonrpc: "2.0",
        id: 1,
        result: { status: "timeout" },
      },
    },
  ])
  const client = createGatekeeperClient({ mcpUrl: "http://local/mcp", fetchImpl })
  await assert.rejects(
    () => client.waitForApproval({ approvalId: "appr_1", timeoutSeconds: 1 }),
    (err) => {
      assert.ok(err instanceof ApprovalTimeoutError)
      return true
    }
  )
})
