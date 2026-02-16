import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Approvals Tab @smoke @p0', () => {
  test('renders pending approvals after seeding', async ({ page, server, api }) => {
    // Seed actions that generate pending approvals
    const approvalIds = await api.seedActions();
    expect(approvalIds.length).toBeGreaterThan(0);

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');

    // Pending container should have content
    await expect(dashboard.pendingContainer).toBeVisible({ timeout: 10000 });

    // Expand the first group (may be collapsed if >2 items)
    await dashboard.pendingGroups.first().locator('.group-head').click();
    await page.waitForTimeout(300);

    // Should have approve/deny buttons inside the group
    await expect(dashboard.approveButtons.first()).toBeVisible({ timeout: 5000 });
    await expect(dashboard.denyButtons.first()).toBeVisible();
  });

  test('shows pending count badge', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Badge should show pending count (visible = not .none class)
    await expect(dashboard.pendingBadge).toBeVisible({ timeout: 10000 });
    const badgeText = await dashboard.pendingBadge.textContent();
    expect(Number(badgeText?.trim())).toBeGreaterThan(0);
  });

  test('history sub-tab shows decisions after seeding', async ({ page, server, api }) => {
    // Seed actions — some get auto-decided (ALLOW/DENY) which populates history
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');
    await dashboard.switchSubTab('history');

    // History table should have rows from auto-decided actions
    await expect(dashboard.historyRows.first()).toBeVisible({ timeout: 10000 });
    const rowCount = await dashboard.historyRows.count();
    expect(rowCount).toBeGreaterThan(0);
  });

  test('approvals tab renders without errors', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('approvals');

    // Tab should render the approvals container without errors
    await expect(dashboard.pendingContainer).toBeVisible({ timeout: 10000 });
  });
});
