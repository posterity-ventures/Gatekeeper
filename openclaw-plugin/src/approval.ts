import { callMcp } from "./mcp-client.js"

export type ToolCallParams = {
  name: string
  arguments: Record<string, unknown>
  session_id: string
  agent_id: string
  token?: string
}

export type ToolCallResult = {
  status?: string
  approval_id?: string
  risk?: string
  reason?: string
  rule_hits?: string[]
  [key: string]: unknown
}

export type ApprovalWaitResult = {
  status: "approved" | "denied" | "timeout"
  token_id?: string
}

export type TokenStore = {
  get(sessionId: string): string | undefined
  set(sessionId: string, tokenId: string): void
}

export async function callToolWithApproval(
  mcpUrl: string,
  params: ToolCallParams,
  tokenStore: TokenStore,
  timeoutSeconds: number
): Promise<ToolCallResult> {
  const sessionToken = tokenStore.get(params.session_id)
  const initial = await callMcp<ToolCallResult>(mcpUrl, "tools/call", {
    ...params,
    token: sessionToken,
  })
  if (initial.status !== "approval_required") {
    return initial
  }

  if (!initial.approval_id) {
    return {
      status: "approval_failed",
      reason: "missing_approval_id",
    }
  }

  const approval = await callMcp<ApprovalWaitResult>(mcpUrl, "approvals/wait", {
    approval_id: initial.approval_id,
    timeout_seconds: timeoutSeconds,
  })

  if (approval.status !== "approved" || !approval.token_id) {
    return {
      status: approval.status,
      approval_id: initial.approval_id,
    }
  }

  tokenStore.set(params.session_id, approval.token_id)
  return callMcp<ToolCallResult>(mcpUrl, "tools/call", {
    ...params,
    token: approval.token_id,
  })
}
