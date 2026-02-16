import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Audit Tab @smoke @p0', () => {
  test('renders audit table with entries after seeding', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    // Audit table should have rows
    await expect(dashboard.auditRows.first()).toBeVisible({ timeout: 10000 });
    const rowCount = await dashboard.auditRows.count();
    expect(rowCount).toBeGreaterThan(0);
  });

  test('shows audit verification banner', async ({ page, server, api }) => {
    await api.submitAction({
      tool: 'shell.exec', argv: ['ls'],
      session_id: 'e2e-audit', agent_id: 'test',
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    // Audit banner should be visible with chain info
    await expect(dashboard.auditBanner).toBeVisible({ timeout: 5000 });
    const bannerText = await dashboard.auditBanner.textContent();
    expect(bannerText).toContain('Audit Chain');
  });

  test('has filter dropdown and search input', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('audit');

    // Filter dropdown and search input should be present
    await expect(dashboard.auditFilterDropdown).toBeVisible({ timeout: 5000 });
    await expect(dashboard.auditSearchInput).toBeVisible();
  });
});
