const DEFAULT_TIMEOUT_MS = 30_000
const DEFAULT_APPROVAL_TIMEOUT_SECONDS = 60

const ERR_ACTION_DENIED = -32001
const ERR_UPSTREAM = -32002

export class GatekeeperError extends Error {
  constructor(message, { code, data, method, params, responseBody } = {}) {
    super(message)
    this.name = "GatekeeperError"
    this.code = code
    this.data = data
    this.method = method
    this.params = params
    this.responseBody = responseBody
  }
}

export class ApprovalTimeoutError extends GatekeeperError {
  constructor(message = "Approval wait timed out", meta = {}) {
    super(message, meta)
    this.name = "ApprovalTimeoutError"
  }
}

function ensureFetch(fetchImpl) {
  if (typeof fetchImpl === "function") {
    return fetchImpl
  }
  if (typeof globalThis.fetch === "function") {
    return globalThis.fetch.bind(globalThis)
  }
  throw new Error("Fetch implementation is required (Node >= 18 or pass fetchImpl).")
}

async function jsonRpc({ mcpUrl, method, params, timeoutMs, fetchImpl }) {
  const doFetch = ensureFetch(fetchImpl)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  const requestBody = {
    jsonrpc: "2.0",
    id: 1,
    method,
    params,
  }

  try {
    const response = await doFetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    })
    const text = await response.text()
    let payload
    try {
      payload = JSON.parse(text)
    } catch {
      throw new GatekeeperError("Invalid JSON-RPC response body", {
        method,
        params,
        responseBody: text,
      })
    }
    if (!response.ok) {
      throw new GatekeeperError(`HTTP error ${response.status}`, {
        method,
        params,
        responseBody: payload,
      })
    }
    if (payload.error) {
      throw new GatekeeperError(payload.error.message || "JSON-RPC error", {
        code: payload.error.code,
        data: payload.error.data,
        method,
        params,
        responseBody: payload,
      })
    }
    return payload.result
  } finally {
    clearTimeout(timer)
  }
}

export function createGatekeeperClient({
  mcpUrl = "http://localhost:8081/mcp",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  approvalTimeoutSeconds = DEFAULT_APPROVAL_TIMEOUT_SECONDS,
  fetchImpl,
} = {}) {
  async function listTools({ sessionId, agentId }) {
    return jsonRpc({
      mcpUrl,
      timeoutMs,
      fetchImpl,
      method: "tools/list",
      params: {
        session_id: sessionId,
        agent_id: agentId,
      },
    })
  }

  async function callTool({ name, arguments: args = {}, sessionId, agentId, token }) {
    return jsonRpc({
      mcpUrl,
      timeoutMs,
      fetchImpl,
      method: "tools/call",
      params: {
        name,
        arguments: args,
        session_id: sessionId,
        agent_id: agentId,
        token,
      },
    })
  }

  async function waitForApproval({ approvalId, timeoutSeconds = approvalTimeoutSeconds }) {
    const result = await jsonRpc({
      mcpUrl,
      timeoutMs,
      fetchImpl,
      method: "approvals/wait",
      params: {
        approval_id: approvalId,
        timeout_seconds: timeoutSeconds,
      },
    })
    if (result?.status === "timeout") {
      throw new ApprovalTimeoutError("Approval wait timed out", {
        method: "approvals/wait",
        params: { approval_id: approvalId, timeout_seconds: timeoutSeconds },
      })
    }
    return result
  }

  async function callWithApproval({
    name,
    arguments: args = {},
    sessionId,
    agentId,
    timeoutSeconds = approvalTimeoutSeconds,
    onApprovalRequired,
  }) {
    const first = await callTool({
      name,
      arguments: args,
      sessionId,
      agentId,
    })
    if (first?.status !== "approval_required") {
      return { result: first, approvalId: null, tokenId: null }
    }

    if (typeof onApprovalRequired === "function") {
      await onApprovalRequired(first)
    }

    const approvalId = first.approval_id
    const wait = await waitForApproval({ approvalId, timeoutSeconds })
    if (wait.status !== "approved" || !wait.token_id) {
      throw new GatekeeperError(`Approval did not grant token (status=${wait.status})`, {
        method: "approvals/wait",
        params: { approval_id: approvalId, timeout_seconds: timeoutSeconds },
      })
    }

    const second = await callTool({
      name,
      arguments: args,
      sessionId,
      agentId,
      token: wait.token_id,
    })

    return {
      result: second,
      approvalId,
      tokenId: wait.token_id,
    }
  }

  return {
    listTools,
    callTool,
    waitForApproval,
    callWithApproval,
    errorCodes: {
      actionDenied: ERR_ACTION_DENIED,
      upstreamError: ERR_UPSTREAM,
    },
  }
}
