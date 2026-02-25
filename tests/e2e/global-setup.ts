/**
 * Playwright global setup: build binary, start server ONCE before all tests.
 * Server info is persisted to a temp file so fixtures can read it.
 */
import { execFileSync, spawn } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const BINARY_PATH = path.join(PROJECT_ROOT, 'gatekeeper-unified-test');
const ADMIN_SECRET = 'e2e-test-secret';
const SERVER_INFO_PATH = path.join(os.tmpdir(), 'gk-e2e-server-info.json');
const SERVER_PID_PATH = path.join(os.tmpdir(), 'gk-e2e-server.pid');

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (addr && typeof addr !== 'string') {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error('Could not get port')));
      }
    });
  });
}

async function waitForHealthy(baseURL: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseURL}/healthz`);
      if (res.ok) return;
    } catch {
      // server not ready yet
    }
    await new Promise(r => setTimeout(r, 200));
  }
  throw new Error(`Server not healthy after ${timeoutMs}ms`);
}

async function globalSetup() {
  // Build binary
  console.log('[e2e] Building gatekeeper-unified...');
  execFileSync('go', ['build', '-o', BINARY_PATH, './api/cmd/gatekeeper-unified/'], {
    cwd: PROJECT_ROOT,
    stdio: 'pipe',
    timeout: 60_000,
  });
  console.log('[e2e] Binary built successfully');

  // Start server
  const port = await getFreePort();
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'gk-e2e-'));
  fs.writeFileSync(path.join(workspace, 'test.txt'), 'hello world\n');

  const env = {
    ...process.env,
    GKU_ADDR: `127.0.0.1:${port}`,
    GKU_ADMIN_SECRET: ADMIN_SECRET,
    GKU_WORKSPACE: workspace,
    GKU_SANDBOX: 'none',
    GKU_UNSAFE_DEV_MODE: '1',
  };

  const proc = spawn(BINARY_PATH, [], {
    cwd: PROJECT_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: true, // survives parent exit
  });

  proc.stderr?.on('data', (data: Buffer) => {
    process.stderr.write(`[gk] ${data}`);
  });

  proc.unref(); // don't block Node exit

  const baseURL = `http://127.0.0.1:${port}`;
  await waitForHealthy(baseURL);

  // Persist server info for test fixtures
  const info = { baseURL, port, adminSecret: ADMIN_SECRET, workspace, pid: proc.pid };
  fs.writeFileSync(SERVER_INFO_PATH, JSON.stringify(info));
  fs.writeFileSync(SERVER_PID_PATH, String(proc.pid));

  console.log(`[e2e] Server started on port ${port} (pid ${proc.pid})`);
}

export default globalSetup;
