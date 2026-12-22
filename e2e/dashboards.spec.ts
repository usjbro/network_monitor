import { test, expect, type Page } from '@playwright/test';

// KAN-331: the dashboard pages in a real browser, with DASHBOARDS=1
// (playwright.dashboards.config.ts). Covers what jsdom can't: the real grid
// layout, the CSP with the grid's inline styles, a reload from disk, and a
// narrow viewport. Any CSP violation fails the test in a production build
// (E2E_PRODUCTION=1, as CI runs it); `next dev` injects inline styles of its
// own on every page, so the check is off there.
const CHECK_CSP = process.env.E2E_PRODUCTION === '1';

function watchCsp(page: Page): string[] {
  const violations: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' && /Content Security Policy/i.test(msg.text())) violations.push(msg.text());
  });
  return violations;
}

async function newDashboard(page: Page): Promise<string> {
  await page.goto('/dashboards');
  await page.getByRole('button', { name: 'New dashboard' }).focus();
  await page.keyboard.press('Enter');
  await page.waitForURL(/\/dashboards\/[0-9a-f-]{36}$/);
  await expect(page.getByRole('heading', { name: 'Untitled dashboard' })).toBeVisible();
  return page.url();
}

async function addGadget(page: Page, section: string, title: string, type: string) {
  await page.getByRole('region', { name: section }).getByRole('button', { name: 'Add gadget' }).focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Add gadget' });
  await dialog.getByLabel('Title').fill(title);
  await dialog.getByLabel('Visualization').selectOption(type);
  // Enter on the Add button: Enter inside a <select> doesn't submit the form in Linux Chromium.
  await dialog.getByRole('button', { name: 'Add' }).press('Enter');
  await expect(page.getByRole('group', { name: new RegExp(`^${title}, `) })).toBeVisible();
}

const cell = (page: Page, title: string) =>
  page.locator('[data-grid-x]').filter({ has: page.getByRole('group', { name: new RegExp(`^${title}, `) }) });

test('create, arrange by keyboard alone, save, reload', async ({ page }) => {
  const csp = watchCsp(page);
  const url = await newDashboard(page);

  await page.getByRole('button', { name: 'Edit' }).focus();
  await page.keyboard.press('Enter');
  await addGadget(page, 'Main', 'Bandwidth', 'line-chart');
  await addGadget(page, 'Main', 'DNS errors', 'vertical-bar-chart');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-y', '3');

  // Pick up DNS errors, move it four columns right (it rises beside
  // Bandwidth), drop it.
  await page.getByRole('group', { name: /^DNS errors, / }).focus();
  await page.keyboard.press('Enter');
  for (let i = 0; i < 4; i++) await page.keyboard.press('ArrowRight');
  await page.keyboard.press('Shift+ArrowRight');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('status')).toContainText('DNS errors dropped');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-x', '4');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-y', '0');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-w', '5');

  await page.getByRole('button', { name: 'Add tab' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('tab', { name: 'Untitled tab', selected: true })).toBeVisible();
  await page.getByRole('button', { name: 'Add section' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('region')).toHaveCount(2);

  await page.getByRole('button', { name: 'Save' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByText('Unsaved changes')).toHaveCount(0);

  await page.goto(url);
  await expect(page.getByRole('tab')).toHaveCount(2);
  await expect(cell(page, 'Bandwidth')).toHaveAttribute('data-grid-x', '0');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-x', '4');
  await expect(cell(page, 'DNS errors')).toHaveAttribute('data-grid-y', '0');
  await page.getByRole('tab', { name: 'Untitled tab' }).click();
  await expect(page.getByRole('region')).toHaveCount(2);

  if (CHECK_CSP) expect(csp).toEqual([]);
});

test('leaving with unsaved edits asks first', async ({ page }) => {
  await newDashboard(page);
  await page.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('button', { name: 'Add section' }).click();
  let asked = '';
  page.once('dialog', async (dialog) => {
    asked = dialog.message();
    await dialog.dismiss();
  });
  await page.getByRole('link', { name: 'Dashboards' }).click();
  expect(asked).toBe('Discard unsaved changes?');
  await expect(page).toHaveURL(/\/dashboards\/[0-9a-f-]{36}$/);
});

test('narrow viewport: one column and no Edit button', async ({ page }) => {
  const csp = watchCsp(page);
  await page.setViewportSize({ width: 600, height: 900 });
  await newDashboard(page);
  await expect(page.getByText('Editing needs a wider screen.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Edit' })).toHaveCount(0);
  if (CHECK_CSP) expect(csp).toEqual([]);
});

test('keyboard swaps stacked gadgets and keeps focus through the reorder', async ({ page }) => {
  await newDashboard(page);
  await page.getByRole('button', { name: 'Edit' }).click();
  await addGadget(page, 'Main', 'Top', 'line-chart');
  await addGadget(page, 'Main', 'Bottom', 'line-chart');
  await expect(cell(page, 'Bottom')).toHaveAttribute('data-grid-y', '3');
  await page.getByRole('group', { name: /^Bottom, / }).focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('ArrowUp'); // swaps: Bottom now comes first in the page
  await expect(cell(page, 'Bottom')).toHaveAttribute('data-grid-y', '0');
  await expect(cell(page, 'Top')).toHaveAttribute('data-grid-y', '3');
  await page.keyboard.press('ArrowRight'); // still picked up and focused
  await page.keyboard.press('Enter');
  await expect(page.getByRole('status')).toContainText('Bottom dropped');
  await expect(cell(page, 'Bottom')).toHaveAttribute('data-grid-x', '1');
});

test('after a Save, one Back leaves the dashboard', async ({ page }) => {
  await newDashboard(page);
  await page.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('button', { name: 'Add section' }).click();
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Unsaved changes')).toHaveCount(0);
  await page.goBack();
  await expect(page).toHaveURL(/\/dashboards$/);
  await expect(page.getByRole('button', { name: 'New dashboard' })).toBeVisible();
});
