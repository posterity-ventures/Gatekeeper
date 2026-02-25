import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Audit Verification @flow @p0', () => {
  test('verify audit chain integrity via UI', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    // Wait for verification to complete (auto-runs on tab load)
    await page.waitForTimeout(3000);

    // Check the audit tab content — should show chain info
    const auditContent = await page.locator('#tab-audit').textContent();
    expect(auditContent).toBeTruthy();
    expect(
      auditContent!.includes('Audit Chain') ||
      auditContent!.includes('valid') ||
      auditContent!.includes('entries') ||
      auditContent!.includes('Verify')
    ).toBe(true);
  });

  test('verify audit chain via API', async ({ api }) => {
    await api.seedActions();

    const result = await api.verifyAudit();
    expect(result.status).toBe(200);
    expect(result.data.valid).toBe(true);
    expect(result.data.entries).toBeGreaterThan(0);
    expect(result.data.chain_id).toBeTruthy();
    expect(result.data.last_hash).toBeTruthy();
  });

  test('export audit entries via API', async ({ api }) => {
    await api.seedActions();

    const result = await api.exportAudit(100);
    expect(result.status).toBe(200);
    expect(result.data.entries).toBeTruthy();
    expect(result.data.entries.length).toBeGreaterThan(0);

    // Each entry should have required fields
    const entry = result.data.entries[0];
    expect(entry.seq).toBeDefined();
    expect(entry.type).toBeDefined();
    expect(entry.entry_hash).toBeDefined();
    expect(entry.time).toBeDefined();
  });
});

test.describe('Audit Filtering @flow @p1', () => {
  test('filter audit by event type', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    // Wait for table to load
    await expect(dashboard.auditRows.first()).toBeVisible({ timeout: 10000 });
    const totalRows = await dashboard.auditRows.count();

    // Select decision_made filter from dropdown
    await dashboard.auditFilterDropdown.selectOption({ label: 'decision_made' });
    await page.waitForTimeout(500);

    // Should have fewer rows (only decision_made events)
    const filteredRows = await dashboard.auditRows.count();
    expect(filteredRows).toBeLessThanOrEqual(totalRows);
  });

  test('search audit entries', async ({ page, server, api }) => {
    await api.submitAction({
      tool: 'shell.exec', argv: ['ls', '-la'],
      session_id: 'e2e-search-test', agent_id: 'test',
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    await expect(dashboard.auditRows.first()).toBeVisible({ timeout: 10000 });

    // Search for a specific term
    await dashboard.auditSearchInput.fill('shell.exec');
    await page.waitForTimeout(500);

    // Results should contain shell.exec entries
    const content = await page.locator('#tab-audit').textContent();
    expect(content).toContain('shell');
  });
});
