package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	runnerexec "gatekeeper/runner/internal/exec"
)

const (
	runnerAuthHeader          = "X-Gatekeeper-Runner-Token"
	runnerAuthFailureReason   = "runner_auth_failed"
	defaultDevSecret          = "dev-secret-change-me"
	reasonRunnerSecretInvalid = "runner_secret_invalid"
)

func main() {
	gkEnv := os.Getenv("GK_ENV")
	if gkEnv == "" {
		gkEnv = "dev"
	}
	sharedSecret := os.Getenv("GK_RUNNER_SHARED_SECRET")
	warn, err := validateRunnerSecret(gkEnv, sharedSecret)
	if err != nil {
		log.Fatalf("FATAL: %s: %v", reasonRunnerSecretInvalid, err)
	}
	if warn {
		log.Println("WARN: default dev secret in use; override GK_RUNNER_SHARED_SECRET")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/v1/exec/shell", requireRunnerAuth(sharedSecret, handleShell))
	mux.HandleFunc("/v1/exec/fs", requireRunnerAuth(sharedSecret, handleFs))
	mux.HandleFunc("/v1/exec/net", requireRunnerAuth(sharedSecret, handleNet))

	server := &http.Server{
		Addr:              ":7070",
		ReadHeaderTimeout: 5 * time.Second,
		Handler:           mux,
	}

	log.Printf("sandbox-runner listening on %s", server.Addr)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("runner server error: %v", err)
	}
}

func handleShell(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req runnerexec.ShellRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	resp, err := runnerexec.RunShell(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, resp)
}

func handleFs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req runnerexec.FsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	resp, err := runnerexec.RunFs(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, resp)
}

func handleNet(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "network disabled", http.StatusForbidden)
}

func validateRunnerSecret(env, secret string) (bool, error) {
	if env != "dev" && (secret == "" || secret == defaultDevSecret) {
		return false, fmt.Errorf("%s: GK_ENV=%s requires non-default GK_RUNNER_SHARED_SECRET", reasonRunnerSecretInvalid, env)
	}
	if env == "dev" && secret == defaultDevSecret {
		return true, nil
	}
	return false, nil
}

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func requireRunnerAuth(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secret == "" || r.Header.Get(runnerAuthHeader) != secret {
			http.Error(w, runnerAuthFailureReason, http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
	}
}
