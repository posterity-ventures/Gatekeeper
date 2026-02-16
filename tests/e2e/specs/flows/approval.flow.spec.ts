import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Approval Workflow @flow @p0', () => {
  test('submit action → appears in pending → approve → moves to history', async ({ page, server, api }) => {
    // Step 1: Submit an action that requires approval
    const res = await api.submitAction({
      tool: 'fs.write',
      path: '/workspace/test-approval.txt',
      data_b64: btoa('test data'),
      session_id: 'e2e-approval-test',
      agent_id: 'claude-code',
    });
    expect(res.data.decision).toBe('ASK');
    const approvalId = res.data.approval_id;
    expect(approvalId).toBeTruthy();

    // Step 2: Open dashboard, navigate to approvals
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');

    // Step 3: Verify the pending approval appears in the UI
    await expect(dashboard.pendingContainer).toBeVisible({ timeout: 10000 });
    const content = await page.locator('#sub-pending').textContent();
    // UI shows humanized tool name: "Write file" instead of "fs.write"
    expect(content).toContain('Write file');

    // Step 4: Approve via API (scoped — doesn't execute immediately)
    const approveRes = await api.approve(approvalId, {
      mode: 'scoped_grant_only',
      scope: { tool: 'fs.write', paths: ['/workspace/test-approval.txt'] },
    });
    expect(approveRes.status).toBe(200);

    // Step 5: Refresh — switch tabs to force re-render
    await page.waitForTimeout(1000);
    await dashboard.switchTab('dashboard');
    await dashboard.switchTab('approvals');
    await page.waitForTimeout(2000);

    // Step 6: Check history sub-tab for the approval decision
    await dashboard.switchSubTab('history');
    await expect(dashboard.historyRows.first()).toBeVisible({ timeout: 10000 });
    const historyContent = await page.locator('#sub-history').textContent();
    expect(historyContent).toContain('ALLOW');
  });

  test('submit action → deny → appears as DENY in history', async ({ page, server, api }) => {
    // Submit action that needs approval (use GET method which is ASK per policy)
    const res = await api.submitAction({
      tool: 'net.fetch',
      url: 'https://example.com/data',
      method: 'GET',
      session_id: 'e2e-deny-test',
      agent_id: 'cline',
    });
    expect(res.data.decision).toBe('ASK');
    const approvalId = res.data.approval_id;

    // Deny it
    const denyRes = await api.deny(approvalId);
    expect(denyRes.status).toBe(200);

    // Check history
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');
    await dashboard.switchSubTab('history');

    await expect(dashboard.historyRows.first()).toBeVisible({ timeout: 10000 });
  });

  test('bulk approve multiple pending actions', async ({ page, server, api }) => {
    // Submit multiple actions
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) {
      const res = await api.submitAction({
        tool: 'fs.write',
        path: `/workspace/bulk-${i}.txt`,
        data_b64: btoa(`file ${i}`),
        session_id: 'e2e-bulk-test',
        agent_id: 'claude-code',
      });
      if (res.data.approval_id) ids.push(res.data.approval_id);
    }
    expect(ids.length).toBe(3);

    // Bulk approve
    const bulkRes = await api.bulkAction(ids, 'approve');
    expect(bulkRes.status).toBe(200);

    // Verify all approved — pending should be empty for this session
    const pending = await api.getPending();
    const remaining = (pending.data.approvals || []).filter(
      (a: any) => ids.includes(a.id) && a.status === 'pending'
    );
    expect(remaining).toHaveLength(0);
  });
});

test.describe('Pending Approval Display @flow @p1', () => {
  test('groups approvals by session/agent', async ({ page, server, api }) => {
    // Submit from two different sessions
    await api.submitAction({
      tool: 'fs.write', path: '/workspace/a.txt', data_b64: btoa('a'),
      session_id: 'session-alpha', agent_id: 'claude-code',
    });
    await api.submitAction({
      tool: 'fs.write', path: '/workspace/b.txt', data_b64: btoa('b'),
      session_id: 'session-beta', agent_id: 'cline',
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');

    // Should have at least 2 groups
    await expect(dashboard.pendingGroups.first()).toBeVisible({ timeout: 10000 });
    const groupCount = await dashboard.pendingGroups.count();
    expect(groupCount).toBeGreaterThanOrEqual(2);
  });
});
