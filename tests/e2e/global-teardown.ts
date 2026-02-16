/**
 * Playwright global teardown: stop the server started in global-setup.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const SERVER_INFO_PATH = path.join(os.tmpdir(), 'gk-e2e-server-info.json');
const SERVER_PID_PATH = path.join(os.tmpdir(), 'gk-e2e-server.pid');

async function globalTeardown() {
  // Kill server process
  try {
    const pid = parseInt(fs.readFileSync(SERVER_PID_PATH, 'utf-8').trim());
    if (pid) {
      process.kill(pid, 'SIGTERM');
      console.log(`[e2e] Server stopped (pid ${pid})`);
    }
  } catch {
    // already dead or no PID file
  }

  // Clean up workspace
  try {
    const info = JSON.parse(fs.readFileSync(SERVER_INFO_PATH, 'utf-8'));
    if (info.workspace) {
      fs.rmSync(info.workspace, { recursive: true, force: true });
    }
  } catch {
    // no info file
  }

  // Clean up temp files
  try { fs.unlinkSync(SERVER_INFO_PATH); } catch {}
  try { fs.unlinkSync(SERVER_PID_PATH); } catch {}
}

export default globalTeardown;
