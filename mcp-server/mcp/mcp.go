// Package mcp re-exports mcp-server/internal/mcp for use by the unified binary.
package mcp

import "gatekeeper/mcp-server/internal/mcp"

type Server = mcp.Server
type GatekeeperClient = mcp.GatekeeperClient
type Action = mcp.Action
type Scope = mcp.Scope
type TokenInfo = mcp.TokenInfo
type ApprovalInfo = mcp.ApprovalInfo
type SubmitResponse = mcp.SubmitResponse

var NewServer = mcp.NewServer
