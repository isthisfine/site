// Playwright harness for `npm run test:e2e` (PLAN.md §9). Tests live in tests/e2e/ (owned by qa).
// tools/e2e-site.mjs builds a copy of site/ with drafts (the starting CVEs are drafts) in a FIXED
// temp dir, so every worker re-evaluating this config agrees on it and site/ is never touched.
// tools/serve.mjs then serves that copy with the production headers from site/_headers.
//   E2E_SITE_ROOT  the built tree (set here; tests/e2e/helpers.mjs reads it)
//   E2E_PORT       default 8788, separate from `npm run serve` (8787) so it is never reused by mistake
//   E2E_NO_DRAFTS=1  test the production state (no drafts) instead
import { defineConfig, devices } from '@playwright/test';
import { E2E_SITE_DIR } from './tools/e2e-site.mjs';

const PORT = Number(process.env.E2E_PORT || 8788);
const BASE_URL = `http://127.0.0.1:${PORT}`;
process.env.E2E_SITE_ROOT ||= E2E_SITE_DIR;
const SITE_ROOT = process.env.E2E_SITE_ROOT;
const q = (s) => `"${s.replace(/(["\\$`])/g, '\\$1')}"`;

export default defineConfig({
  testDir: './tests/e2e',
  outputDir: './test-results',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : [['list']],
  timeout: 30_000,
  expect: { timeout: 5_000 },
  use: {
    baseURL: BASE_URL,
    trace: 'retain-on-failure',
    // Real CSP enforcement: never bypass it in tests.
    bypassCSP: false,
    serviceWorkers: 'block',
  },
  projects: [
    { name: 'chromium-light', use: { ...devices['Desktop Chrome'], colorScheme: 'light' } },
    { name: 'chromium-dark', use: { ...devices['Desktop Chrome'], colorScheme: 'dark' } },
    { name: 'mobile', use: { ...devices['Pixel 7'], colorScheme: 'light' } },
  ],
  webServer: {
    command: `node tools/e2e-site.mjs ${q(SITE_ROOT)}${process.env.E2E_NO_DRAFTS ? ' --no-drafts' : ''} && node tools/serve.mjs --root ${q(SITE_ROOT)} --port ${PORT} --quiet`,
    url: `${BASE_URL}/`,
    // Never reuse: a stray server could be serving site/ without drafts.
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
