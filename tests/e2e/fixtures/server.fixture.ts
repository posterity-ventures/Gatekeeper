/**
 * Server fixture: reads server info from the temp file written by global-setup.
 * The server is started once in globalSetup and torn down in globalTeardown.
 */
import { test as base } from '@playwright/test';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const SERVER_INFO_PATH = path.join(os.tmpdir(), 'gk-e2e-server-info.json');

type ServerInfo = {
  baseURL: string;
  port: number;
  adminSecret: string;
  workspace: string;
};

let cachedInfo: ServerInfo | null = null;

function getServerInfo(): ServerInfo {
  if (cachedInfo) return cachedInfo;
  const data = fs.readFileSync(SERVER_INFO_PATH, 'utf-8');
  cachedInfo = JSON.parse(data) as ServerInfo;
  return cachedInfo;
}

// Extend Playwright test with server fixture
export const test = base.extend<{
  server: ServerInfo;
  api: ApiHelper;
}>({
  server: async ({}, use) => {
    await use(getServerInfo());
  },
  api: async ({}, use) => {
    await use(new ApiHelper(getServerInfo()));
  },
});

export { expect } from '@playwright/test';

/**
 * API helper for seeding data and interacting with the server during tests.
 */
export class ApiHelper {
  constructor(private server: ServerInfo) {}

  get baseURL() { return this.server.baseURL; }
  get adminSecret() { return this.server.adminSecret; }

  private async request(method: string, path: string, body?: any, headers?: Record<string, string>): Promise<any> {
    const res = await fetch(`${this.server.baseURL}${path}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...headers,
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    try {
      return { status: res.status, data: JSON.parse(text) };
    } catch {
      return { status: res.status, data: text };
    }
  }

  private adminHeaders(): Record<string, string> {
    return { 'X-GK-Admin-Secret': this.server.adminSecret };
  }

  async submitAction(action: Record<string, any>) {
    return this.request('POST', '/v1/actions/submit', action);
  }

  async getPending() {
    return this.request('GET', '/v1/approvals/pending');
  }

  async approve(approvalId: string, opts?: { mode?: string; ttl_seconds?: number; uses?: number; scope?: Record<string, any> }) {
    return this.request(
      'POST',
      `/v1/approvals/${approvalId}/approve`,
      { mode: 'one_shot', ttl_seconds: 300, uses: 1, ...opts },
      this.adminHeaders(),
    );
  }

  async deny(approvalId: string) {
    return this.request('POST', `/v1/approvals/${approvalId}/deny`, {}, this.adminHeaders());
  }

  async bulkAction(ids: string[], action: 'approve' | 'deny') {
    return this.request('POST', '/v1/approvals/bulk', { ids, action }, this.adminHeaders());
  }

  async createQuickRule(rule: Record<string, any>) {
    return this.request('POST', '/v1/rules/quick', rule, this.adminHeaders());
  }

  async deleteQuickRule(id: string) {
    return this.request('DELETE', `/v1/rules/quick?id=${id}`, undefined, this.adminHeaders());
  }

  async getQuickRules() {
    return this.request('GET', '/v1/rules/quick');
  }

  async getHealth() {
    return this.request('GET', '/healthz');
  }

  async getAuditTail(n = 50) {
    return this.request('GET', `/v1/audit/tail?n=${n}`);
  }

  async verifyAudit() {
    return this.request('GET', '/v1/audit/verify');
  }

  async exportAudit(limit = 1000) {
    return this.request('GET', `/v1/audit/export?limit=${limit}`);
  }

  async getSessions() {
    return this.request('GET', '/v1/sessions/exposure');
  }

  async getRulesets() {
    return this.request('GET', '/v1/rulesets');
  }

  async getActiveTokens(sessionId?: string) {
    const qs = sessionId ? `?session_id=${sessionId}` : '';
    return this.request('GET', `/v1/tokens/active${qs}`);
  }

  async seedActions(): Promise<string[]> {
    const approvalIds: string[] = [];

    await this.submitAction({
      tool: 'shell.exec', argv: ['ls', '-la'],
      session_id: 'e2e-agent-1', agent_id: 'claude-code',
    });

    await this.submitAction({
      tool: 'shell.exec', argv: ['rm', '-rf', '/'],
      session_id: 'e2e-agent-2', agent_id: 'openclaw',
    });

    const writeRes = await this.submitAction({
      tool: 'fs.write', path: '/workspace/output.txt', data_b64: btoa('hello'),
      session_id: 'e2e-agent-1', agent_id: 'claude-code',
    });
    if (writeRes.data.approval_id) approvalIds.push(writeRes.data.approval_id);

    const fetchRes = await this.submitAction({
      tool: 'net.fetch', url: 'https://example.com/api', method: 'GET',
      session_id: 'e2e-agent-1', agent_id: 'claude-code',
    });
    if (fetchRes.data.approval_id) approvalIds.push(fetchRes.data.approval_id);

    await this.submitAction({
      tool: 'fs.read', path: '/etc/passwd',
      session_id: 'e2e-agent-2', agent_id: 'openclaw',
    });

    return approvalIds;
  }
}
