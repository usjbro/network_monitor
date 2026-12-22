import { test, expect } from '@playwright/test';

// KAN-331: with DASHBOARDS unset (the default suite), the dashboard pages
// don't exist.
test('/dashboards and /dashboards/<id> are 404 with the flag off', async ({ page }) => {
  expect((await page.goto('/dashboards'))?.status()).toBe(404);
  expect((await page.goto('/dashboards/00000000-0000-4000-8000-000000000000'))?.status()).toBe(404);
});
