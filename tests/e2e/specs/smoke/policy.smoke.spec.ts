import { test, expect } from '../../fixtures/server.fixture';
import { DashboardPage } from '../../pages/dashboard.page';

test.describe('Policy Tab @smoke @p1', () => {
  test('renders policy cards with tool permissions', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('policy');

    // Policy grid should be visible
    await expect(dashboard.policyGrid).toBeVisible({ timeout: 10000 });

    // Should display tool permission text (ALLOW/ASK/DENY)
    const content = await page.locator('#tab-policy').textContent();
    expect(content).toBeTruthy();
    expect(
      content!.includes('ALLOW') || content!.includes('ASK') || content!.includes('DENY')
    ).toBe(true);
  });

  test('shows ruleset metadata', async ({ page, server }) => {
    const dashboard = new DashboardPage(page);
    await dashboard.goto(server.baseURL);
    await dashboard.switchTab('policy');

    // Should show version info from the rulepack
    const content = await page.locator('#tab-policy').textContent();
    expect(content).toBeTruthy();
    expect(content).toContain('0.1.0');
  });
});
