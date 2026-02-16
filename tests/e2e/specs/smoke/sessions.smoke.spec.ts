import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Sessions Tab @smoke @p1', () => {
  test('renders session cards after seeding', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('sessions');

    // Session cards should appear (we seeded from 2 sessions)
    await expect(dashboard.sessionCards.first()).toBeVisible({ timeout: 10000 });
    const cardCount = await dashboard.sessionCards.count();
    expect(cardCount).toBeGreaterThanOrEqual(1);
  });

  test('shows session summary counts', async ({ page, server, api }) => {
    await api.seedActions();

    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('sessions');

    // Summary bar should show session counts
    await expect(dashboard.sessionSummaryBar).toBeVisible({ timeout: 5000 });
    const summaryText = await dashboard.sessionSummaryBar.textContent();
    expect(summaryText).toContain('Sessions');
  });

  test('sessions tab renders without errors', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('sessions');

    // Sessions tab should render either cards or empty state
    await expect(dashboard.sessionSummaryBar).toBeVisible({ timeout: 5000 });
    const summaryText = await dashboard.sessionSummaryBar.textContent();
    expect(summaryText).toContain('Sessions');
  });
});
