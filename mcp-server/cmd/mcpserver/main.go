package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"gatekeeper/mcp-server/internal/mcp"
)

func main() {
	port := envOr("MCP_PORT", "8081")
	apiBase := envOr("GK_API_BASE", "http://gatekeeper-api:8080")

	client := mcp.NewGKClient(apiBase)
	server := mcp.NewServer(client)

	mux := http.NewServeMux()
	mux.Handle("/mcp", server)

	addr := ":" + port
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("mcp-server listening on %s", addr)
	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func envOr(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}
