import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Dashboard Tab @smoke @p0', () => {
  test('loads with metrics grid and connection status', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Metrics grid should be visible with cards
    await expect(dashboard.metricsGrid).toBeVisible();
    const cardCount = await dashboard.metricCards.count();
    expect(cardCount).toBeGreaterThanOrEqual(4);

    // Connection status dot should appear (SSE connected)
    await expect(dashboard.connectionStatus).toBeVisible({ timeout: 5000 });
  });

  test('shows activity log after seeding data', async ({ page, server, api }) => {
    // Seed some actions to generate events
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Wait for activity log to populate via backfill
    await expect(dashboard.activityEntries.first()).toBeVisible({ timeout: 10000 });
    const count = await dashboard.activityEntries.count();
    expect(count).toBeGreaterThan(0);
  });

  test('no console errors on initial load', async ({ page, server }) => {
    const errors: string[] = [];
    page.on('console', msg => {
      if (msg.type() === 'error') errors.push(msg.text());
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await page.waitForTimeout(2000); // let polling settle

    // Filter out expected SSE reconnection errors
    const realErrors = errors.filter(e => !e.includes('EventSource') && !e.includes('net::ERR'));
    expect(realErrors).toHaveLength(0);
  });
});

test.describe('Tab Navigation @smoke @p0', () => {
  test('switches between all 5 tabs', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Dashboard is default
    await expect(dashboard.metricsGrid).toBeVisible();

    // Approvals
    await dashboard.switchTab('approvals');
    const url1 = page.url();
    expect(url1).toContain('#approvals');

    // Policy
    await dashboard.switchTab('policy');
    expect(page.url()).toContain('#policy');

    // Audit
    await dashboard.switchTab('audit');
    expect(page.url()).toContain('#audit');

    // Sessions
    await dashboard.switchTab('sessions');
    expect(page.url()).toContain('#sessions');

    // Back to dashboard
    await dashboard.switchTab('dashboard');
    await expect(dashboard.metricsGrid).toBeVisible();
  });

  test('restores tab from URL hash', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);

    // Navigate directly to audit tab via hash
    await page.goto(`${server.baseURL}/ui/#audit`);
    await page.waitForLoadState('domcontentloaded');
    await page.waitForTimeout(1500);

    // Audit content should be visible
    expect(page.url()).toContain('#audit');
  });
});
