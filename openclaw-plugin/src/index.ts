import path from "node:path"
import { Type } from "@sinclair/typebox"
import { parse as parseShell } from "shell-quote"
import { McpError } from "./mcp-client.js"
import { callToolWithApproval, ToolCallResult } from "./approval.js"

type OpenClawApi = {
  registerTool: (tool: {
    name: string
    description: string
    parameters: unknown
    execute: (id: string, params: Record<string, unknown>, context?: any) => Promise<any>
  }) => void
  config?: {
    get?: (key: string) => unknown
    [key: string]: unknown
  }
  pluginConfig?: Record<string, unknown>
  getConfig?: (key: string) => unknown
}

type TokenStore = Map<string, string>

const DEFAULT_MCP_URL = "http://localhost:8081/mcp"
const DEFAULT_WORKSPACE_MOUNT = "/workspace"
const DEFAULT_APPROVAL_TIMEOUT_SECONDS = 60

function getConfigValue(api: OpenClawApi, key: string, fallback: string): string {
  const pluginValue = getPluginConfigValue(api, key)
  if (typeof pluginValue === "string" && pluginValue.trim() !== "") {
    return pluginValue
  }
  if (api.config?.get) {
    const value = api.config.get(key)
    if (typeof value === "string" && value.trim() !== "") {
      return value
    }
  }
  if (typeof api.getConfig === "function") {
    const value = api.getConfig(key)
    if (typeof value === "string" && value.trim() !== "") {
      return value
    }
  }
  if (api.config && typeof api.config === "object") {
    const value = getNested(api.config, key)
    if (typeof value === "string" && value.trim() !== "") {
      return value
    }
  }
  return fallback
}

function getPluginConfigValue(api: OpenClawApi, key: string): unknown {
  if (!api.pluginConfig || typeof api.pluginConfig !== "object") {
    return undefined
  }
  const pluginConfig = api.pluginConfig
  const value = getNested(pluginConfig, key)
  if (value !== undefined) {
    return value
  }
  if (key.startsWith("gatekeeper.")) {
    return getNested(pluginConfig, key.slice("gatekeeper.".length))
  }
  return undefined
}

function getNested(obj: Record<string, unknown>, dottedKey: string): unknown {
  return dottedKey.split(".").reduce<unknown>((acc, part) => {
    if (!acc || typeof acc !== "object") {
      return undefined
    }
    return (acc as Record<string, unknown>)[part]
  }, obj)
}

function getSessionId(context?: any): string {
  return (
    context?.sessionKey ||
    context?.sessionId ||
    context?.session_id ||
    "openclaw-session"
  )
}

function getAgentId(context?: any): string {
  return context?.agentId || context?.agent_id || "openclaw-agent"
}

function parseArgv(input: string): string[] {
  const parts = parseShell(input)
  const argv: string[] = []
  for (const part of parts) {
    if (typeof part !== "string") {
      throw new Error("command_contains_unsupported_tokens")
    }
    if (part.trim() !== "") {
      argv.push(part)
    }
  }
  return argv
}

function isPathWithin(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate)
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative))
}

function toPosix(input: string): string {
  return input.split(path.sep).join(path.posix.sep)
}

function toRunnerPath(
  inputPath: string,
  workspaceRoot: string,
  workspaceMount: string
): string {
  const rootAbs = path.resolve(workspaceRoot)
  const mountPosix = toPosix(workspaceMount)
  let absPath: string

  if (path.isAbsolute(inputPath)) {
    const inputPosix = toPosix(path.normalize(inputPath))
    if (inputPosix === mountPosix || inputPosix.startsWith(mountPosix + "/")) {
      const relPosix = inputPosix.slice(mountPosix.length).replace(/^\/+/, "")
      absPath = path.resolve(rootAbs, relPosix)
    } else {
      absPath = path.resolve(inputPath)
    }
  } else {
    absPath = path.resolve(rootAbs, inputPath)
  }

  if (!isPathWithin(rootAbs, absPath)) {
    throw new Error("path_outside_workspace")
  }

  const relative = path.relative(rootAbs, absPath)
  const relPosix = toPosix(relative)
  if (relPosix === "") {
    return mountPosix
  }
  return path.posix.join(mountPosix, relPosix)
}

function decodeBase64Text(dataB64: string): { text?: string; isBinary: boolean } {
  try {
    const buf = Buffer.from(dataB64, "base64")
    const text = buf.toString("utf8")
    const roundtrip = Buffer.from(text, "utf8").toString("base64")
    if (roundtrip !== dataB64) {
      return { isBinary: true }
    }
    return { text, isBinary: false }
  } catch {
    return { isBinary: true }
  }
}

function wrapText(payload: unknown) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2)
  return {
    content: [{ type: "text", text }],
  }
}

function formatToolResult(tool: string, result: ToolCallResult) {
  if (tool === "fs.read" && typeof result.data_b64 === "string") {
    const decoded = decodeBase64Text(result.data_b64)
    if (!decoded.isBinary) {
      return wrapText({
        bytes: result.bytes,
        content: decoded.text,
      })
    }
    return wrapText({
      bytes: result.bytes,
      data_b64: result.data_b64,
      note: "binary_content",
    })
  }

  if (tool === "net.fetch" && typeof result.body_b64 === "string") {
    const decoded = decodeBase64Text(result.body_b64)
    if (!decoded.isBinary) {
      return wrapText({
        status_code: result.status_code,
        content_type: result.content_type,
        body: decoded.text,
        bytes: result.bytes,
      })
    }
    return wrapText({
      status_code: result.status_code,
      content_type: result.content_type,
      body_b64: result.body_b64,
      bytes: result.bytes,
    })
  }

  return wrapText(result)
}

export default function registerGatekeeperTools(api: OpenClawApi) {
  const mcpUrl = getConfigValue(
    api,
    "mcpUrl",
    getConfigValue(api, "gatekeeper.mcpUrl", DEFAULT_MCP_URL)
  )
  const workspaceRoot = getConfigValue(
    api,
    "workspaceRoot",
    getConfigValue(api, "gatekeeper.workspaceRoot", process.cwd())
  )
  const workspaceMount = getConfigValue(
    api,
    "workspaceMount",
    getConfigValue(api, "gatekeeper.workspaceMount", DEFAULT_WORKSPACE_MOUNT)
  )
  const timeoutRaw = getConfigValue(
    api,
    "approvalTimeoutSeconds",
    getConfigValue(
      api,
      "gatekeeper.approvalTimeoutSeconds",
      String(DEFAULT_APPROVAL_TIMEOUT_SECONDS)
    )
  )
  const approvalTimeoutSeconds = Number(timeoutRaw) || DEFAULT_APPROVAL_TIMEOUT_SECONDS
  const tokenStore: TokenStore = new Map()

  api.registerTool({
    name: "gk.shell.exec",
    description: "Execute a shell command via Gatekeeper sandbox",
    parameters: Type.Object(
      {
        argv: Type.Optional(Type.Array(Type.String(), { description: "Command argv" })),
        command: Type.Optional(Type.String({ description: "Shell command string" })),
      },
      { additionalProperties: false }
    ),
    async execute(_id, params, context) {
      try {
        const argv =
          Array.isArray(params.argv) && params.argv.length > 0
            ? params.argv.map(String)
            : typeof params.command === "string"
            ? parseArgv(params.command)
            : []
        if (argv.length === 0) {
          return wrapText({ error: "argv_required" })
        }
        const result = await callToolWithApproval(
          mcpUrl,
          {
            name: "shell.exec",
            arguments: { argv },
            session_id: getSessionId(context),
            agent_id: getAgentId(context),
          },
          tokenStore,
          approvalTimeoutSeconds
        )
        return formatToolResult("shell.exec", result)
      } catch (err) {
        return wrapText(formatError(err))
      }
    },
  })

  api.registerTool({
    name: "gk.fs.read",
    description: "Read a file via Gatekeeper (path relative to workspace root)",
    parameters: Type.Object(
      {
        path: Type.String({ description: "File path (relative to workspace root)" }),
      },
      { additionalProperties: false }
    ),
    async execute(_id, params, context) {
      try {
        const runnerPath = toRunnerPath(
          String(params.path || ""),
          workspaceRoot,
          workspaceMount
        )
        const result = await callToolWithApproval(
          mcpUrl,
          {
            name: "fs.read",
            arguments: { path: runnerPath },
            session_id: getSessionId(context),
            agent_id: getAgentId(context),
          },
          tokenStore,
          approvalTimeoutSeconds
        )
        return formatToolResult("fs.read", result)
      } catch (err) {
        return wrapText(formatError(err))
      }
    },
  })

  api.registerTool({
    name: "gk.fs.write",
    description: "Write a file via Gatekeeper (path relative to workspace root)",
    parameters: Type.Object(
      {
        path: Type.String({ description: "File path (relative to workspace root)" }),
        content: Type.String({ description: "File contents" }),
      },
      { additionalProperties: false }
    ),
    async execute(_id, params, context) {
      try {
        const runnerPath = toRunnerPath(
          String(params.path || ""),
          workspaceRoot,
          workspaceMount
        )
        const result = await callToolWithApproval(
          mcpUrl,
          {
            name: "fs.write",
            arguments: { path: runnerPath, data: String(params.content ?? "") },
            session_id: getSessionId(context),
            agent_id: getAgentId(context),
          },
          tokenStore,
          approvalTimeoutSeconds
        )
        return formatToolResult("fs.write", result)
      } catch (err) {
        return wrapText(formatError(err))
      }
    },
  })

  api.registerTool({
    name: "gk.net.fetch",
    description: "Fetch a URL via Gatekeeper egress proxy",
    parameters: Type.Object(
      {
        url: Type.String({ description: "URL to fetch" }),
        method: Type.Optional(Type.String({ description: "HTTP method" })),
        headers: Type.Optional(Type.Record(Type.String(), Type.String())),
        body: Type.Optional(Type.String({ description: "Request body (string)" })),
        body_b64: Type.Optional(Type.String({ description: "Request body (base64)" })),
      },
      { additionalProperties: false }
    ),
    async execute(_id, params, context) {
      try {
        const args: Record<string, unknown> = { url: String(params.url || "") }
        if (typeof params.method === "string" && params.method.trim() !== "") {
          args.method = params.method
        }
        if (params.headers && typeof params.headers === "object") {
          args.headers = params.headers
        }
        if (typeof params.body_b64 === "string" && params.body_b64 !== "") {
          args.body_b64 = params.body_b64
        } else if (typeof params.body === "string" && params.body !== "") {
          args.body = params.body
        }
        const result = await callToolWithApproval(
          mcpUrl,
          {
            name: "net.fetch",
            arguments: args,
            session_id: getSessionId(context),
            agent_id: getAgentId(context),
          },
          tokenStore,
          approvalTimeoutSeconds
        )
        return formatToolResult("net.fetch", result)
      } catch (err) {
        return wrapText(formatError(err))
      }
    },
  })
}

function formatError(err: unknown) {
  if (err instanceof McpError) {
    return {
      error: err.message,
      code: err.code,
      data: err.data,
    }
  }
  if (err instanceof Error) {
    return { error: err.message }
  }
  return { error: "unknown_error" }
}
