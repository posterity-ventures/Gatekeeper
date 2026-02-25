import { Page, Locator } from '@playwright/test';

export class DashboardPage {
  readonly page: Page;

  constructor(page: Page) {
    this.page = page;
  }

  // --- Navigation ---

  /** Navigate to the dashboard UI */
  async goto(baseURL: string) {
    await this.page.goto(`${baseURL}/ui/`);
    await this.page.waitForLoadState('domcontentloaded');
    // Wait for initial render (SSE prevents networkidle)
    await this.page.waitForTimeout(1500);
  }

  /** Switch to a tab by clicking its nav button */
  async switchTab(tabName: string) {
    await this.page.locator(`.tab-btn[onclick*="switchTab('${tabName}')"]`).click();
    // Wait for content to render
    await this.page.waitForTimeout(300);
  }

  /** Switch to a sub-tab */
  async switchSubTab(subTabName: string) {
    await this.page.locator(`[onclick*="switchSubTab('${subTabName}')"]`).click();
    await this.page.waitForTimeout(300);
  }

  // --- Tab Locators ---

  get tabButtons(): Locator {
    return this.page.locator('.tab-btn');
  }

  tabButton(name: string): Locator {
    return this.page.locator(`.tab-btn[onclick*="switchTab('${name}')"]`);
  }

  // --- Dashboard Tab ---

  get metricsGrid(): Locator {
    return this.page.locator('.metrics-grid');
  }

  get metricCards(): Locator {
    return this.page.locator('.metric-card');
  }

  get activityLog(): Locator {
    return this.page.locator('#dashLog');
  }

  get activityEntries(): Locator {
    return this.page.locator('#dashLog .le');
  }

  get connectionStatus(): Locator {
    return this.page.locator('.cdot.ok');
  }

  // --- Approvals Tab ---

  get pendingContainer(): Locator {
    return this.page.locator('#approvals');
  }

  get pendingGroups(): Locator {
    return this.page.locator('#approvals .group');
  }

  get pendingBadge(): Locator {
    return this.page.locator('#pendingBadge:not(.none)');
  }

  get approveButtons(): Locator {
    return this.page.locator('button:has-text("Approve")');
  }

  get denyButtons(): Locator {
    return this.page.locator('button:has-text("Deny")');
  }

  get quickRuleSection(): Locator {
    return this.page.locator('#rulesSection');
  }

  get quickRuleCards(): Locator {
    return this.page.locator('#rulesList .rule-card');
  }

  get historyTable(): Locator {
    return this.page.locator('#sub-history table');
  }

  get historyRows(): Locator {
    return this.page.locator('#historyBody tr');
  }

  // --- Policy Tab ---

  get policyGrid(): Locator {
    return this.page.locator('#policyCards');
  }

  get advisoriesTable(): Locator {
    return this.page.locator('#advisoriesBody');
  }

  get tokensTable(): Locator {
    return this.page.locator('#tokensBody');
  }

  // --- Audit Tab ---

  get auditBanner(): Locator {
    return this.page.locator('.audit-banner');
  }

  get auditTable(): Locator {
    return this.page.locator('#tab-audit table');
  }

  get auditRows(): Locator {
    return this.page.locator('#auditBody tr');
  }

  get auditFilterDropdown(): Locator {
    return this.page.locator('#auditTypeFilter');
  }

  get auditSearchInput(): Locator {
    return this.page.locator('#auditSearch');
  }

  get exportButton(): Locator {
    return this.page.locator('button:has-text("Export")');
  }

  get verifyButton(): Locator {
    return this.page.locator('button:has-text("Verify")');
  }

  // --- Sessions Tab ---

  get sessionCards(): Locator {
    return this.page.locator('#sessGrid .sess');
  }

  get sessionSummaryBar(): Locator {
    return this.page.locator('#sessSummary');
  }

  get sessionEmptyState(): Locator {
    return this.page.locator('#sessGrid .empty');
  }

  // --- Toast Notifications ---

  get toasts(): Locator {
    return this.page.locator('.toast');
  }

  get errorToasts(): Locator {
    return this.page.locator('.toast.error');
  }

  get successToasts(): Locator {
    return this.page.locator('.toast.success');
  }

  // --- Helpers ---

  /** Get the currently active tab name from the URL hash */
  async getActiveTab(): Promise<string> {
    const url = this.page.url();
    const hash = new URL(url).hash.replace('#', '');
    return hash || 'dashboard';
  }

  /** Wait for pending count badge to show a specific value */
  async waitForPendingCount(count: number, timeout = 10_000) {
    if (count === 0) {
      await this.page.locator('#pendingBadge.none').waitFor({ state: 'attached', timeout });
    } else {
      await this.page.waitForFunction(
        (expected) => {
          const badge = document.getElementById('pendingBadge');
          return badge && !badge.classList.contains('none') && badge.textContent?.trim() === String(expected);
        },
        count,
        { timeout },
      );
    }
  }

  /** Get all console errors from the page */
  async collectConsoleErrors(): Promise<string[]> {
    const errors: string[] = [];
    this.page.on('console', msg => {
      if (msg.type() === 'error') errors.push(msg.text());
    });
    return errors;
  }
}
