export type RpcError = {
  code: number
  message: string
  data?: unknown
}

export type RpcResponse<T> = {
  jsonrpc: "2.0"
  id: number | string | null
  result?: T
  error?: RpcError
}

export type RpcRequest = {
  jsonrpc: "2.0"
  id: number | string
  method: string
  params: unknown
}

export class McpError extends Error {
  code?: number
  data?: unknown

  constructor(message: string, code?: number, data?: unknown) {
    super(message)
    this.name = "McpError"
    this.code = code
    this.data = data
  }
}

export async function callMcp<T>(
  url: string,
  method: string,
  params: unknown,
  id: number = Date.now()
): Promise<T> {
  if (typeof fetch !== "function") {
    throw new McpError("fetch unavailable (requires Node 18+)")
  }
  const req: RpcRequest = {
    jsonrpc: "2.0",
    id,
    method,
    params,
  }
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  })
  const text = await resp.text()
  let payload: RpcResponse<T>
  try {
    payload = JSON.parse(text) as RpcResponse<T>
  } catch (err) {
    throw new McpError(`invalid_json_response: ${text.slice(0, 200)}`)
  }
  if (!resp.ok) {
    throw new McpError(`http_${resp.status}`, resp.status, payload)
  }
  if (payload.error) {
    throw new McpError(payload.error.message, payload.error.code, payload.error.data)
  }
  return payload.result as T
}
