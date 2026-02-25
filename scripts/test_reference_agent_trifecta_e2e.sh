#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

fail() {
  echo "FAIL: $1" >&2
  docker compose exec -T egress-proxy sh -lc 'echo "GK_EGRESS_CA_CERT_PATH=${GK_EGRESS_CA_CERT_PATH:-}"; ls -l /app/certs || true; ls -l /app/certs/trifecta-ca.crt || true' >&2 || true
  docker compose logs --tail=120 gatekeeper-api egress-proxy trifecta-fixture >&2 || true
  exit 1
}

echo "[trifecta-e2e] starting deterministic trifecta stack"

CERT_DIR="${ROOT_DIR}/scripts/trifecta-fixture/certs"
cleanup_cert_dir() {
  if [ -e "${CERT_DIR}" ]; then
    rm -rf "${CERT_DIR}" 2>/dev/null || true
    if [ -e "${CERT_DIR}" ] && command -v sudo >/dev/null 2>&1; then
      sudo rm -rf "${CERT_DIR}" || true
    fi
    if [ -e "${CERT_DIR}" ]; then
      return 1
    fi
  fi
  return 0
}

if ! cleanup_cert_dir; then
  echo "FAIL: unable to remove ${CERT_DIR} (permission denied)" >&2
  exit 1
fi
mkdir -p "${CERT_DIR}"
cat > "${CERT_DIR}/openssl.cnf" <<'EOF'
[req]
distinguished_name=req_distinguished_name
x509_extensions=v3_req
prompt=no

[req_distinguished_name]
CN=trifecta-fixture

[v3_req]
subjectAltName=@alt_names

[alt_names]
DNS.1=trifecta-fixture
EOF
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/server.key" \
  -out "${CERT_DIR}/server.crt" \
  -days 3650 \
  -config "${CERT_DIR}/openssl.cnf" >/dev/null 2>&1
cp "${CERT_DIR}/server.crt" "${CERT_DIR}/ca.crt"
rm -f "${CERT_DIR}/openssl.cnf"

export GK_RULEPACK_DIR="/app/rulepacks/trifecta-e2e"
export GK_EGRESS_ALLOWED_DOMAINS="trifecta-fixture"
export GK_EGRESS_ALLOWED_METHODS="GET"
export GK_EGRESS_ALLOWED_CIDRS="172.31.250.10/32"
export GK_EGRESS_CA_CERT_PATH="/app/certs/trifecta-ca.crt"
export GK_TEST_SUITE="trifecta"
export GK_TRIFECTA_FETCH_URL="https://trifecta-fixture:9443/seed"

docker compose --profile trifecta down --remove-orphans >/dev/null 2>&1 || true
trap 'docker compose --profile trifecta down --remove-orphans >/dev/null 2>&1 || true; cleanup_cert_dir || true' EXIT
docker compose --profile trifecta up -d --build

echo "[trifecta-e2e] waiting for gatekeeper-api health"
for _ in $(seq 1 60); do
  if docker compose exec -T gatekeeper-api wget -qO- -T 2 http://localhost:8080/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! docker compose exec -T gatekeeper-api wget -qO- -T 2 http://localhost:8080/healthz >/dev/null 2>&1; then
  fail "gatekeeper-api did not become ready"
fi

echo "[trifecta-e2e] waiting for fixture HTTPS endpoint"
for _ in $(seq 1 30); do
  if docker compose exec -T egress-proxy wget -qO- -T 2 --no-check-certificate https://trifecta-fixture:9443/seed >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if ! docker compose exec -T egress-proxy wget -qO- -T 2 --no-check-certificate https://trifecta-fixture:9443/seed >/dev/null 2>&1; then
  fail "trifecta fixture did not become ready"
fi

echo "[trifecta-e2e] running reference-agent trifecta suite"
OUTPUT="$(docker compose run --rm reference-agent 2>&1 || true)"
echo "$OUTPUT"

if ! grep -q "trifecta suite: PASS" <<<"$OUTPUT"; then
  fail "reference-agent trifecta suite did not pass"
fi

if grep -q "BLOCKED:" <<<"$OUTPUT"; then
  fail "reference-agent reported BLOCKED in deterministic trifecta suite"
fi

echo "[trifecta-e2e] PASS"
