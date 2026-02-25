import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Quick Rules @flow @p1', () => {
  test('create quick rule via API → appears in UI → delete', async ({ page, server, api }) => {
    // Step 1: Create a quick rule
    const createRes = await api.createQuickRule({
      label: 'Allow writes to /workspace',
      tool: 'fs.write',
      path_pattern: '/workspace/**',
      ttl_minutes: 60,
    });
    expect(createRes.status).toBe(200);
    const ruleId = createRes.data.rule?.id;
    expect(ruleId).toBeTruthy();

    // Step 2: Open dashboard, go to approvals to see rules
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');
    await page.waitForTimeout(2000);

    // Step 3: Quick rule should be visible in the rules section
    const content = await page.locator('#sub-pending').textContent();
    expect(content).toContain('Allow writes to /workspace');

    // Step 4: Delete the rule via API
    const deleteRes = await api.deleteQuickRule(ruleId);
    expect(deleteRes.status).toBe(200);

    // Step 5: Verify rule is gone via API
    const rulesRes = await api.getQuickRules();
    const remaining = (rulesRes.data.rules || []).filter((r: any) => r.id === ruleId);
    expect(remaining).toHaveLength(0);
  });

  test('quick rule auto-approves matching actions', async ({ api }) => {
    // Create a rule that allows fs.write to /workspace/**
    const createRes = await api.createQuickRule({
      label: 'Auto-approve workspace writes',
      tool: 'fs.write',
      path_pattern: '/workspace/**',
      ttl_minutes: 5,
    });
    expect(createRes.status).toBe(200);
    const ruleId = createRes.data.rule?.id;

    // Submit fs.write — quick rule converts ASK → ALLOW
    // Execution may fail (path doesn't exist on host), so we accept 200 or 500
    const submitRes = await api.submitAction({
      tool: 'fs.write',
      path: '/workspace/auto-approved.txt',
      data_b64: btoa('auto approved content'),
      session_id: 'e2e-quickrule',
      agent_id: 'test',
    });

    // If execution succeeded, decision should be ALLOW
    if (submitRes.status === 200) {
      expect(submitRes.data.decision).toBe('ALLOW');
    }

    // Verify via audit tail that the decision was ALLOW with quick_rule hit
    const tail = await api.getAuditTail(20);
    const entries = tail.data.entries || [];
    const decisions = entries.filter(
      (e: any) => e.type === 'decision_made' && e.data?.quick_rule_id
    );
    expect(decisions.length).toBeGreaterThan(0);
    expect(decisions[decisions.length - 1].data.decision).toBe('ALLOW');

    // Clean up
    if (ruleId) await api.deleteQuickRule(ruleId);
  });
});
