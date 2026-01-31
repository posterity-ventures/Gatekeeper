package mcp

import (
	"context"
	"encoding/json"
	"net/http"
)

type gatekeeperClient interface {
	SubmitAction(ctx context.Context, action Action, token string) (*SubmitResponse, error)
	ListTokens(ctx context.Context, sessionID string) ([]TokenInfo, error)
	GetApproval(ctx context.Context, approvalID string) (*ApprovalInfo, error)
}

type Server struct {
	client gatekeeperClient
}

func NewServer(client gatekeeperClient) *Server {
	return &Server{client: client}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPCError(w, json.RawMessage("null"), errInvalidRequest, "invalid_request", nil)
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeRPCError(w, safeID(req.ID), errInvalidRequest, "invalid_request", nil)
		return
	}
	var (
		result any
		rerr   *rpcError
	)
	switch req.Method {
	case "tools/list":
		result, rerr = s.handleToolsList(r.Context(), req.Params)
	case "tools/call":
		result, rerr = s.handleToolsCall(r.Context(), req.Params)
	case "approvals/wait":
		result, rerr = s.handleApprovalsWait(r.Context(), req.Params)
	default:
		rerr = &rpcError{Code: errMethodNotFound, Message: "method_not_found"}
	}

	if rerr != nil {
		writeRPCResponse(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      safeID(req.ID),
			Error:   rerr,
		})
		return
	}
	writeRPCResponse(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      safeID(req.ID),
		Result:  result,
	})
}

func safeID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string, data any) {
	writeRPCResponse(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	})
}

func writeRPCResponse(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	_ = enc.Encode(resp)
}
