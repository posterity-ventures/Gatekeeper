import { test, expect } from '../../fixtures/server.fixture';

test.describe('Core API Flows @flow @p0', () => {
  test('health check returns ok', async ({ api }) => {
    const res = await api.getHealth();
    expect(res.status).toBe(200);
    expect(res.data.ok).toBe(true);
    expect(res.data.ruleset).toBeTruthy();
  });

  test('ALLOW decision for safe shell command', async ({ api }) => {
    const res = await api.submitAction({
      tool: 'shell.exec',
      argv: ['ls', '-la'],
      session_id: 'e2e-api-test',
    });
    expect(res.status).toBe(200);
    expect(res.data.decision).toBe('ALLOW');
    expect(res.data.result).toBeTruthy();
    expect(res.data.result.exit_code).toBe(0);
  });

  test('DENY decision for blocked command', async ({ api }) => {
    const res = await api.submitAction({
      tool: 'shell.exec',
      argv: ['rm', '-rf', '/'],
      session_id: 'e2e-api-test',
    });
    expect(res.status).toBe(200);
    expect(res.data.decision).toBe('DENY');
  });

  test('DENY decision for sensitive path read', async ({ api }) => {
    const res = await api.submitAction({
      tool: 'fs.read',
      path: '/etc/passwd',
      session_id: 'e2e-api-test',
    });
    expect(res.status).toBe(200);
    expect(res.data.decision).toBe('DENY');
  });

  test('ASK decision for fs.write', async ({ api }) => {
    const res = await api.submitAction({
      tool: 'fs.write',
      path: '/workspace/test-ask.txt',
      data_b64: btoa('test'),
      session_id: 'e2e-api-test',
    });
    expect(res.status).toBe(200);
    expect(res.data.decision).toBe('ASK');
    expect(res.data.approval_id).toBeTruthy();
  });

  test('ASK decision for net.fetch', async ({ api }) => {
    const res = await api.submitAction({
      tool: 'net.fetch',
      url: 'https://example.com',
      method: 'GET',
      session_id: 'e2e-api-test',
    });
    expect(res.status).toBe(200);
    expect(res.data.decision).toBe('ASK');
    expect(res.data.approval_id).toBeTruthy();
  });

  test('session exposure tracking', async ({ api }) => {
    const sid = 'e2e-exposure-test';
    // fs.read /etc/passwd → CapReadSensitive
    await api.submitAction({
      tool: 'fs.read', path: '/etc/passwd', session_id: sid,
    });
    // net.fetch → CapHasEgress + CapIngestedUntrusted
    await api.submitAction({
      tool: 'net.fetch', url: 'https://example.com', method: 'GET', session_id: sid,
    });

    const sessions = await api.getSessions();
    expect(sessions.status).toBe(200);
    const sessionList = sessions.data.sessions || [];
    const ourSession = sessionList.find((s: any) => s.session_id === sid);
    expect(ourSession).toBeTruthy();
    // At least 2 events from capability classification
    expect(ourSession.event_count).toBeGreaterThanOrEqual(2);
  });

  test('rulesets endpoint returns policy config', async ({ api }) => {
    const res = await api.getRulesets();
    expect(res.status).toBe(200);
    expect(res.data.metadata).toBeTruthy();
    expect(res.data.metadata.version).toBe('0.1.0');
  });
});

test.describe('Token Workflow @flow @p0', () => {
  test('approve with scoped token → token appears in active list', async ({ api }) => {
    // Submit fs.write action that needs approval
    const submitRes = await api.submitAction({
      tool: 'fs.write',
      path: '/workspace/token-test.txt',
      data_b64: btoa('token test'),
      session_id: 'e2e-token-test',
      agent_id: 'claude-code',
    });
    expect(submitRes.data.decision).toBe('ASK');

    // Approve with scoped_grant_only (issues token without executing)
    const approveRes = await api.approve(submitRes.data.approval_id, {
      mode: 'scoped_grant_only',
      ttl_seconds: 600,
      uses: 5,
      scope: { tool: 'fs.write', paths: ['/workspace/token-test.txt'] },
    });
    expect(approveRes.status).toBe(200);
    expect(approveRes.data.token_id).toBeTruthy();

    // Token should appear in active tokens list
    const tokensRes = await api.getActiveTokens();
    expect(tokensRes.status).toBe(200);
    const tokens = tokensRes.data.tokens || [];
    const ourToken = tokens.find((t: any) => t.token_id === approveRes.data.token_id);
    expect(ourToken).toBeTruthy();
  });
});
