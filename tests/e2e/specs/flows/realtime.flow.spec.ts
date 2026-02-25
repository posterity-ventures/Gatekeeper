import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Real-Time Updates @flow @p1', () => {
  test('SSE events update dashboard activity log', async ({ page, server, api }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Wait for SSE to connect
    await page.waitForTimeout(2000);

    // Count initial activity entries
    const initialCount = await dashboard.activityEntries.count();

    // Submit an action (generates SSE events)
    await api.submitAction({
      tool: 'shell.exec',
      argv: ['echo', 'realtime-test'],
      session_id: 'e2e-sse-test',
    });

    // Wait for SSE event to arrive and render
    await page.waitForTimeout(3000);

    // Activity log should have more entries
    const updatedCount = await dashboard.activityEntries.count();
    expect(updatedCount).toBeGreaterThan(initialCount);
  });

  test('pending badge updates in real-time', async ({ page, server, api }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);

    // Wait for SSE connection
    await page.waitForTimeout(2000);

    // Submit action that creates pending approval
    await api.submitAction({
      tool: 'fs.write',
      path: '/workspace/sse-pending.txt',
      data_b64: btoa('pending'),
      session_id: 'e2e-badge-test',
    });

    // Badge should appear/update within polling interval
    await expect(dashboard.pendingBadge).toBeVisible({ timeout: 15000 });
  });
});
