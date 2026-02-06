#!/usr/bin/env bash
set -euo pipefail

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

require_cmd node
require_cmd npm
require_cmd jq

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TAG="preview/v0.1.0"
ART_DIR="${TMP_DIR}/artifacts"
INSTALL_DIR="${TMP_DIR}/install"

scripts/release_preview.sh --tag "${TAG}" --out-dir "${ART_DIR}"
scripts/install_preview_sdk.sh --tag "${TAG}" --artifact-dir "${ART_DIR}" --out-dir "${INSTALL_DIR}"

CONSUMER_DIR="${INSTALL_DIR}/${TAG}/consumer"
if [[ ! -d "${CONSUMER_DIR}/node_modules/@gatekeeper/sdk-js" ]]; then
  echo "Installed SDK not found under consumer node_modules." >&2
  exit 1
fi

(
  cd "${CONSUMER_DIR}"
  node --input-type=module <<'NODE'
import http from 'node:http';
import { createGatekeeperClient } from '@gatekeeper/sdk-js';

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', chunk => (body += chunk.toString()));
  req.on('end', () => {
    const parsed = JSON.parse(body || '{}');
    const response = {
      jsonrpc: '2.0',
      id: parsed.id ?? 1,
      result: {
        tools: [
          { name: 'fs.read', description: 'read file', inputSchema: { type: 'object' } },
          { name: 'shell.exec', description: 'exec', inputSchema: { type: 'object' } }
        ]
      }
    };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  });
});

await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const address = server.address();
const url = `http://127.0.0.1:${address.port}/mcp`;

const client = createGatekeeperClient({ mcpUrl: url });
const result = await client.listTools({ sessionId: 'preview-install-test', agentId: 'preview-install-test' });
if (!Array.isArray(result?.tools) || !result.tools.find(t => t.name === 'fs.read')) {
  throw new Error('SDK smoke call failed after preview install.');
}

server.close();
NODE
)

echo "Preview SDK install smoke test passed."
