package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"gatekeeper/api/internal/advisories"
	"gatekeeper/api/internal/approvals"
	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/budget"
	"gatekeeper/api/internal/events"
	"gatekeeper/api/internal/injection"
	"gatekeeper/api/internal/integrity"
	"gatekeeper/api/internal/mcpproxy"
	"gatekeeper/api/internal/metrics"
	"gatekeeper/api/internal/policy"
	"gatekeeper/api/internal/profiles"
	"gatekeeper/api/internal/quarantine"
	"gatekeeper/api/internal/quickrules"
	"gatekeeper/api/internal/ratelimit"
	"gatekeeper/api/internal/sessions"
	"gatekeeper/api/internal/tokens"
	"gatekeeper/api/internal/webhooks"
	runnerExec "gatekeeper/runner/exec"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Config struct {
	Addr                   string
	RulepackDir            string
	PubKeyPath             string
	AuditPath              string
	Workspace              string
	ApprovalSecret         string
	SandboxMode            string
	UnsafeDevMode          bool
	MaxRequestBytes        int64
	MaxFsWriteBytes        int
	RateLimitRPS           float64
	RateLimitBurst         int
	ProfileName            string
	ProfileFile            string
	WebhookURL             string
	WebhookSecret          string
	AdvisoriesPath         string
	MCPUpstream            string
	QuarantineDir          string
	IntegrityMode          string // "off" | "alert" | "restore"
	IntegrityInterval      int    // seconds
	AdvisoryFeedURL        string
	AdvisoryAllowedDomains string // comma-separated
	AdminSecret            string // GKU_ADMIN_SECRET — required for mutation endpoints
}

func main() {
	// Check if launched as sandbox child process
	if len(os.Args) >= 2 && os.Args[1] == "--sandbox-child" {
		runSandboxChild()
		return
	}

	if len(os.Args) >= 2 && os.Args[1] == "run" {
		if err := runAgent(os.Args[2:]); err != nil {
			log.Fatalf("gatekeeper run: %v", err)
		}
		return
	}

	if len(os.Args) >= 2 && os.Args[1] == "scan" {
		if err := runScan(os.Args[2:]); err != nil {
			log.Fatalf("gatekeeper scan: %v", err)
		}
		return
	}

	if len(os.Args) >= 2 && os.Args[1] == "shield" {
		if err := runShield(os.Args[2:]); err != nil {
			log.Fatalf("gatekeeper shield: %v", err)
		}
		return
	}

	cfg := loadConfig()
	if cfg.AdminSecret == "" {
		log.Println("WARNING: GKU_ADMIN_SECRET not set — admin API endpoints are unauthenticated")
	}

	server, handler, err := buildServer(cfg)
	if err != nil {
		log.Fatalf("server build failed: %v", err)
	}

	log.Printf("gatekeeper-unified listening on %s", cfg.Addr)
	if server.activeProfile != nil {
		log.Printf("  Profile:   %s", server.activeProfile.Name)
		log.Printf("  Info:      %s", server.activeProfile.Description)
		if server.activeProfile.Budget.MaxCostUSD > 0 {
			log.Printf("  Budget:    $%.2f max per session", server.activeProfile.Budget.MaxCostUSD)
		}
	}
	log.Printf("  MCP:       %s/mcp", cfg.Addr)
	log.Printf("  UI:        %s/ui/", cfg.Addr)
	log.Printf("  Sandbox:   %s", server.sandboxMode)
	log.Printf("  Workspace: %s", cfg.Workspace)
	if err := http.ListenAndServe(cfg.Addr, handler); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// buildServer constructs the UnifiedServer and HTTP handler from the given Config.
// It is used by both the default server mode and the embedded server in `gatekeeper run`.
func buildServer(cfg Config) (*UnifiedServer, http.Handler, error) {
	runnerExec.SetWorkspaceRoot(cfg.Workspace)

	// Resolve profile if specified
	var activeProfile *profiles.Profile
	var engine *policy.Engine
	var meta policy.RulepackMetadata

	if cfg.ProfileName != "" {
		var p *profiles.Profile
		var pErr error
		if cfg.ProfileFile != "" {
			p, pErr = profiles.LoadProfileFile(cfg.ProfileFile)
		} else {
			p, pErr = profiles.Resolve(cfg.ProfileName)
		}
		if pErr != nil {
			return nil, nil, fmt.Errorf("profile load failed: %w", pErr)
		}
		activeProfile = p
		policyCfg := profiles.ProfileToPolicyConfig(*p)
		engine = &policy.Engine{Config: policyCfg}
		log.Printf("Profile: %s", p.Name)
		log.Printf("  Info: %s", p.Description)
	} else {
		loadResult, loadErr := policy.LoadRulepack(cfg.RulepackDir, cfg.PubKeyPath, cfg.UnsafeDevMode)
		if loadErr != nil {
			return nil, nil, fmt.Errorf("policy load failed: %w", loadErr)
		}
		engine = &policy.Engine{Config: loadResult.Config}
		meta = loadResult.Metadata
	}

	auditLogger, err := audit.New(cfg.AuditPath)
	if err != nil {
		return nil, nil, fmt.Errorf("audit logger error: %w", err)
	}

	reg := prometheus.NewRegistry()
	m := metrics.New(reg)

	sandboxMode := detectSandboxMode(cfg.SandboxMode)

	budgets := budget.NewStore()
	scanner := injection.NewScanner()

	// Webhooks
	var wh *webhooks.Dispatcher
	if cfg.WebhookURL != "" {
		whCfgs := []webhooks.Config{{
			URL:    cfg.WebhookURL,
			Secret: cfg.WebhookSecret,
		}}
		wh = webhooks.New(whCfgs)
	}

	// Advisories
	advStore := advisories.NewStore()
	if cfg.AdvisoriesPath != "" {
		if err := advStore.Load(cfg.AdvisoriesPath); err != nil {
			log.Printf("warning: could not load advisories from %s: %v", cfg.AdvisoriesPath, err)
		} else {
			log.Printf("Loaded %d advisories from %s", advStore.Count(), cfg.AdvisoriesPath)
		}
	}

	// Quarantine
	var qStore *quarantine.Store
	if cfg.QuarantineDir != "" {
		var qErr error
		qStore, qErr = quarantine.New(cfg.QuarantineDir)
		if qErr != nil {
			return nil, nil, fmt.Errorf("quarantine init failed: %w", qErr)
		}
		log.Printf("Quarantine: %s", cfg.QuarantineDir)
	}

	// Remote advisory feed
	if cfg.AdvisoryFeedURL != "" {
		var domains []string
		if cfg.AdvisoryAllowedDomains != "" {
			for _, d := range strings.Split(cfg.AdvisoryAllowedDomains, ",") {
				d = strings.TrimSpace(d)
				if d != "" {
					domains = append(domains, d)
				}
			}
		}
		count, fetchErr := advisories.FetchAndLoad(advStore, advisories.FetchConfig{
			URL:            cfg.AdvisoryFeedURL,
			AllowedDomains: domains,
		})
		if fetchErr != nil {
			log.Printf("warning: advisory feed fetch failed: %v", fetchErr)
		} else {
			log.Printf("Loaded %d advisories from remote feed", count)
		}
	}

	eventsHub := events.NewHub()
	sessStore := sessions.NewStore()

	server := &UnifiedServer{
		cfg:            cfg,
		approvals:      approvals.NewStore(),
		tokens:         tokens.NewStore(),
		audit:          auditLogger,
		approvalSigner: approvals.NewSigner(cfg.ApprovalSecret),
		events:         eventsHub,
		metrics:        m,
		sessions:       sessStore,
		engine:         engine,
		meta:           meta,
		rateLimiter:    ratelimit.New(cfg.RateLimitRPS, cfg.RateLimitBurst),
		sandboxMode:    sandboxMode,
		activeProfile:  activeProfile,
		budgets:        budgets,
		scanner:        scanner,
		wh:             wh,
		advStore:       advStore,
		quickRules:     quickrules.NewStore(),
		quarantine:     qStore,
	}
	server.emit("ruleset_loaded", map[string]any{"metadata": meta})

	// Integrity watchdog
	if cfg.IntegrityMode != "off" && cfg.IntegrityMode != "" {
		mode, modeErr := integrity.ParseMode(cfg.IntegrityMode)
		if modeErr != nil {
			return nil, nil, fmt.Errorf("integrity mode: %w", modeErr)
		}
		interval := time.Duration(cfg.IntegrityInterval) * time.Second
		if interval <= 0 {
			interval = 30 * time.Second
		}
		watchdog := integrity.New(cfg.Workspace, mode, func(evt integrity.DriftEvent) {
			server.emit("integrity_drift", evt)
		})
		if err := watchdog.Init(); err != nil {
			if mode == integrity.ModeRestore {
				return nil, nil, fmt.Errorf("integrity watchdog init failed (mode=restore): %w", err)
			}
			log.Printf("warning: integrity watchdog init failed: %v", err)
		} else {
			ctx, cancel := context.WithCancel(context.Background())
			server.stopIntegrity = cancel
			go watchdog.Start(ctx, interval)
			log.Printf("Integrity: mode=%s interval=%ds", cfg.IntegrityMode, cfg.IntegrityInterval)
		}
	}

	// MCP: either proxy mode or local adapter
	var mcpHandler http.Handler
	if cfg.MCPUpstream != "" {
		proxy, proxyErr := mcpproxy.New(cfg.MCPUpstream, engine, auditLogger, scanner, sessStore, eventsHub)
		if proxyErr != nil {
			return nil, nil, fmt.Errorf("MCP proxy init failed: %w", proxyErr)
		}
		proxy.UseSharedStores(server.approvals, server.tokens)
		mcpHandler = proxy
		log.Printf("MCP Mode: proxy -> %s", cfg.MCPUpstream)
	} else {
		mcpAdapter := &MCPAdapter{server: server}
		mcpHandler = newMCPServer(mcpAdapter)
	}

	mux := http.NewServeMux()
	adminWrap := func(h http.HandlerFunc) http.HandlerFunc {
		return withAdminAuth(cfg.AdminSecret, h)
	}
	mux.Handle("/mcp", mcpHandler)
	mux.HandleFunc("/v1/actions/submit", server.handleSubmit)
	mux.HandleFunc("/v1/approvals/pending", server.handlePendingApprovals)
	mux.HandleFunc("/v1/approvals/", adminWrap(server.handleApprovalDecision))
	mux.HandleFunc("/v1/tokens/validate", server.handleTokenValidate)
	mux.HandleFunc("/v1/tokens/active", server.handleTokensActive)
	mux.HandleFunc("/v1/events", server.handleEvents)
	mux.HandleFunc("/v1/rulesets", server.handleRulesets)
	mux.HandleFunc("/v1/rulesets/reload", adminWrap(server.handleRulesetsReload))
	mux.HandleFunc("/v1/profile", server.handleProfile)
	mux.HandleFunc("/v1/profiles", server.handleProfiles)
	mux.HandleFunc("/v1/budget", server.handleBudget)
	mux.HandleFunc("/v1/budget/record", server.handleBudgetRecord)
	mux.HandleFunc("/v1/sessions/exposure", server.handleSessionsExposure)
	mux.HandleFunc("/v1/sessions/", server.handleSessionExposure)
	mux.HandleFunc("/v1/audit/verify", server.handleAuditVerify)
	mux.HandleFunc("/v1/audit/export", server.handleAuditExport)
	mux.HandleFunc("/v1/audit/tail", server.handleAuditTail)
	mux.HandleFunc("/v1/advisories", adminWrap(server.handleAdvisories))
	mux.HandleFunc("/v1/rules/quick", adminWrap(server.handleQuickRules))
	mux.HandleFunc("/v1/approvals/bulk", adminWrap(server.handleBulkApprovalAction))
	mux.HandleFunc("/v1/quarantine", server.handleQuarantine)
	mux.HandleFunc("/healthz", server.handleHealthz)
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.Handle("/ui/", http.StripPrefix("/ui/", noCacheHandler(http.FileServer(http.FS(uiFS)))))

	return server, withCORS(mux), nil
}

func runSandboxChild() {
	var req SandboxRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
		os.Exit(1)
	}
	runnerExec.SetWorkspaceRoot(req.Workspace)

	var resp SandboxResponse
	switch req.Op {
	case "shell":
		result, err := runnerExec.RunShell(runnerExec.ShellRequest{
			Argv:           req.Argv,
			TimeoutSeconds: req.TimeoutSeconds,
			MaxOutputBytes: req.MaxOutputBytes,
			AllowedArgv0:   req.AllowedArgv0,
		})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.Shell = result
		}
	case "fs":
		result, err := runnerExec.RunFs(runnerExec.FsRequest{
			Op:      req.FsOp,
			Path:    req.Path,
			DataB64: req.DataB64,
		})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.Fs = result
		}
	case "git.commit":
		result, err := runnerExec.RunGitCommit(runnerExec.GitCommitRequest{
			Files:   req.GitFiles,
			Message: req.GitMessage,
		})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.GitCommit = result
		}
	case "git.push":
		result, err := runnerExec.RunGitPush(runnerExec.GitPushRequest{
			Branch:          req.GitBranch,
			BlockedBranches: req.GitBlockedBranch,
		})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.GitPush = result
		}
	case "git.pr":
		result, err := runnerExec.RunGitPR(runnerExec.GitPRRequest{
			Title: req.GitPRTitle,
			Body:  req.GitPRBody,
			Base:  req.GitPRBase,
		})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.GitPR = result
		}
	default:
		resp.Error = "unknown op"
	}

	if err := json.NewEncoder(os.Stdout).Encode(resp); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(1)
	}
}

func loadConfig() Config {
	secret := envOr("GKU_APPROVAL_SECRET", "")
	if secret == "" {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		secret = hex.EncodeToString(buf)
	}
	return Config{
		Addr:                   envOr("GKU_ADDR", "127.0.0.1:8080"),
		RulepackDir:            envOr("GKU_RULEPACK_DIR", "./rulepacks/default"),
		PubKeyPath:             envOr("GKU_PUBKEY_PATH", "./rulepacks/dev-pubkey/public.pem"),
		AuditPath:              envOr("GKU_AUDIT_PATH", "./audit.jsonl"),
		Workspace:              envOr("GKU_WORKSPACE", "./workspace"),
		ApprovalSecret:         secret,
		SandboxMode:            envOr("GKU_SANDBOX_MODE", "auto"),
		UnsafeDevMode:          envOr("GKU_UNSAFE_DEV_MODE", "") == "1",
		MaxRequestBytes:        envInt64Or("GKU_MAX_REQUEST_BYTES", 256*1024),
		MaxFsWriteBytes:        envIntOr("GKU_MAX_FS_WRITE_BYTES", 64*1024),
		RateLimitRPS:           envFloatOr("GKU_RL_RPS", 5.0),
		RateLimitBurst:         envIntOr("GKU_RL_BURST", 20),
		ProfileName:            envOr("GKU_PROFILE", ""),
		ProfileFile:            envOr("GKU_PROFILE_FILE", ""),
		WebhookURL:             envOr("GKU_WEBHOOK_URL", ""),
		WebhookSecret:          envOr("GKU_WEBHOOK_SECRET", ""),
		AdvisoriesPath:         envOr("GKU_ADVISORIES_PATH", ""),
		MCPUpstream:            envOr("GKU_MCP_UPSTREAM", ""),
		QuarantineDir:          envOr("GKU_QUARANTINE_DIR", ""),
		IntegrityMode:          envOr("GKU_INTEGRITY_MODE", "off"),
		IntegrityInterval:      envIntOr("GKU_INTEGRITY_INTERVAL", 30),
		AdvisoryFeedURL:        envOr("GKU_ADVISORY_FEED_URL", ""),
		AdvisoryAllowedDomains: envOr("GKU_ADVISORY_ALLOWED_DOMAINS", ""),
		AdminSecret:            envOr("GKU_ADMIN_SECRET", ""),
	}
}

func envOr(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

func envIntOr(key string, fallback int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64Or(key string, fallback int64) int64 {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envFloatOr(key string, fallback float64) float64 {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.ParseFloat(val, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func withAdminAuth(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secret == "" {
			next(w, r)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next(w, r)
			return
		}
		provided := r.Header.Get("X-GK-Admin-Secret")
		if !hmac.Equal([]byte(provided), []byte(secret)) {
			writeJSONError(w, http.StatusUnauthorized, "admin_secret_required")
			return
		}
		next(w, r)
	}
}

func noCacheHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		next.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-GK-Token, X-GK-Admin-Secret")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func detectSandboxMode(mode string) string {
	if mode != "auto" && mode != "" {
		return mode
	}
	return detectPlatformSandbox()
}

// Ensure time import is used via loadConfig's usage.
var _ = time.Now
