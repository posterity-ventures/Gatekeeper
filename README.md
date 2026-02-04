# Gatekeeper

Gatekeeper is a self-hosted execution gate for AI agents. Agents are untrusted.
Gatekeeper is the policy boundary.

## Quickstart

1) Generate a dev keypair (private key is local-only).

```
./scripts/gen-dev-keypair.sh
```

2) Sign the default rulepack.

```
./scripts/sign-rulepack.sh
```

3) Configure a local runner secret.

```
cp .env.example .env
# or
./scripts/rotate_dev_secret.sh
```

4) Build and run (internal networks only).

```
docker compose up --build
```

In this mode, services communicate over internal networks and host ports are not
published. Use the scripts in `scripts/` or `docker compose exec` for access.

**Host access (optional)**  
If you want to reach the UI/API/MCP from your laptop, use the host override:

```
docker compose -f docker-compose.yml -f docker-compose.host.yml up -d --build
```

UI: `http://localhost:3000`  
API: `http://localhost:8080`  
MCP: `http://localhost:8081/mcp`

## Rulepack Signature

Gatekeeper refuses to start if the rulepack signature fails. For local
development, you can bypass verification:

```
GK_UNSAFE_DEV_MODE=1 docker compose up --build
```

## Token Semantics

Tokens only satisfy policy decisions that are `ASK`. They never override `DENY`
or `BLOCKED`. If an action should be approvable, the policy must return `ASK`.

Approvals support two modes: `scoped_grant_only` mints a scoped capability token
only (no execution), while `one_shot_run_now` executes immediately and consumes
the token on approval.

## Core Endpoints

- `POST /v1/actions/submit`
- `GET /v1/approvals/pending`
- `POST /v1/approvals/{id}/approve`
- `POST /v1/approvals/{id}/deny`
- `POST /v1/tokens/validate`
- `GET /v1/tokens/active`
- `GET /v1/rulesets`
- `POST /v1/rulesets/reload`
- `GET /v1/events` (SSE)
- `GET /metrics` (Prometheus)
- `GET /healthz`

## MCP Proxy

Gatekeeper includes an MCP HTTP JSON-RPC proxy on `http://localhost:8081/mcp`.
See `docs/MCP_PROXY.md` for usage and security notes.

## Controlled Egress

Outbound HTTP access is only available via a dedicated `egress-proxy` service
and the `net.fetch` tool. See `docs/EGRESS_PROXY.md` for details and demo usage.

To verify isolation:

```
sh scripts/test_egress_isolation.sh
```

## Runner Authentication

The API and runner share a token via `GK_RUNNER_SHARED_SECRET`. The API sends
`X-Gatekeeper-Runner-Token` on runner requests; the runner rejects missing or
invalid tokens.

## Testing

```
go test ./...
```

The `reference-agent` container runs deterministic integration cases when
`docker compose up --build` is executed.

To ensure deterministic Docker builds, keep vendored Go modules up to date:

```
sh scripts/check_vendor_clean.sh
```

## Security Regressions

The Anton Incident Suite validates blocked paths, shell escapes, and destructive patterns:

```
sh scripts/anton_suite.sh
```

See `docs/ANTON_INCIDENT_SUITE.md` for details.

## Observability

The `obs` profile starts Prometheus and Grafana:

```
docker compose --profile obs up --build
```
