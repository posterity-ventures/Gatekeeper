# Egress Proxy

Gatekeeper provides controlled outbound HTTP access via a dedicated `egress-proxy`
service. Only the proxy is allowed to reach the public internet; all other
services run on internal-only networks.

## Threat model and posture

- Deny-by-default: `net.fetch` is blocked unless policy explicitly allows domains/methods
- Approval-gated: `net.fetch` requires scoped tokens (ASK -> ALLOW only)
- SSRF protection: rejects localhost/`.local`; private/reserved destinations are blocked unless explicitly allowed by policy CIDR constraints
- Minimal logging: host + method only; no full URLs or payloads
- Strict limits: timeouts and response-size caps; redirects disabled

## How it works

1. Agent submits `net.fetch` action to Gatekeeper API
2. Policy returns `ASK` only for allowlisted domain + method
3. Scoped approval grants a `net.fetch` token
4. Gatekeeper calls `egress-proxy` to execute request

## Configuration

Environment variables:
- `GK_EGRESS_URL` (default `http://egress-proxy:7080`)
- `GK_EGRESS_SHARED_SECRET`
- `GK_EGRESS_TIMEOUT` (default `10s`)
- `GK_EGRESS_MAX_RESPONSE_BYTES` (default `1048576`)
- `GK_EGRESS_MAX_BODY_BYTES` (default `65536`)
- `GK_EGRESS_ALLOWED_DOMAINS` (comma-separated, default `example.com,mcp-server`)
- `GK_EGRESS_ALLOWED_METHODS` (comma-separated, default `GET`)
- `GK_EGRESS_ALLOWED_CIDRS` (comma-separated, optional)
- `GK_EGRESS_CA_CERT_PATH` (optional PEM root CA bundle for internal HTTPS endpoints)

`egress-proxy` requires the `X-Gatekeeper-Egress-Token` header on all requests except `/healthz`.

## Drift Fail-Closed

Gatekeeper API and egress-proxy compare a deterministic policy hash for `net.fetch`.
If hashes drift, egress execution fails closed with HTTP `503`.

- Drift reason enum: `egress_policy_drift`
- Policy deny reason enum: `egress_denied`

## Demo rulepack

The demo rulepack in `rulepacks/demo-egress` allows **GET** to `example.com` only.

## Default rulepack note (PR6)

The default rulepack now includes an explicit `net.fetch` allowlist:
- Domains: `example.com`, `mcp-server`
- Methods: `GET`

`mcp-server` is included to support deterministic integration coverage of the
approved execution path while still relying on egress SSRF controls.

Run the demo script:

```
sh scripts/demo_netfetch.sh
```

## Egress isolation test

```
sh scripts/test_egress_isolation.sh
```

## net.fetch policy and drift tests

```
scripts/test_net_fetch_policy.sh
scripts/test_egress_drift_failclosed.sh
scripts/test_reference_agent_trifecta_e2e.sh
```
