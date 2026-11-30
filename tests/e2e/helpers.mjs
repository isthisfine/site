// Shared e2e helpers (owned by qa).
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, dirname, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test as base, expect } from '@playwright/test';

/**
 * The site is light by default and ignores prefers-color-scheme (owner, design v2); dark comes only
 * from the toggle or a saved choice. So the chromium-dark project saves the choice before any script
 * runs, the same thing the toggle does. Every spec imports `test` from here, not from @playwright/test.
 */
export const test = base.extend({
  page: async ({ page }, use, info) => {
    if (info.project.use?.colorScheme === 'dark') await page.addInitScript(() => { try { localStorage.setItem('itf-theme', 'dark'); } catch { /* storage blocked */ } });
    await use(page);
  },
});
export { expect };

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
/** The built tree being served (a --drafts build in a temp dir; see playwright.config). */
export const SITE_ROOT = process.env.E2E_SITE_ROOT ? resolve(process.env.E2E_SITE_ROOT) : join(ROOT, 'site');

export const { toPlainText } = await import(pathToFileURL(join(ROOT, 'site/assets/js/markup.js')).href);

function walk(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).sort().flatMap((n) => {
    if (n.startsWith('.')) return [];
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

/** Every HTML page in the served tree, as URL paths ("/", "/learn/", "/cve/CVE-…/"). */
export function pagePaths() {
  return walk(SITE_ROOT)
    .filter((f) => f.endsWith('.html'))
    .map((f) => '/' + relative(SITE_ROOT, f).split(sep).join('/'))
    .map((p) => (p.endsWith('/404.html') ? p : p.replace(/index\.html$/, '').replace(/\.html$/, '')))
    .sort();
}

/** One representative path per page type, for the heavier checks (both color modes, 320px). */
export function pageTypes() {
  const all = pagePaths();
  const first = (pred) => all.find(pred);
  return [...new Set([
    '/',
    first((p) => p.startsWith('/cve/')),
    first((p) => p === '/learn/'), first((p) => p.startsWith('/learn/') && p !== '/learn/'),
    first((p) => p.startsWith('/agents')), first((p) => p.startsWith('/privacy')),
    first((p) => p.startsWith('/reviewers')), first((p) => p.startsWith('/hall-of-hype')),
    first((p) => p === '/404.html'),
  ].filter(Boolean))];
}

/** CVE source records with testCases (data/ is the only place testCases live). */
export function cveRecords() {
  const dir = join(ROOT, 'data', 'cves');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => f.endsWith('.json')).sort()
    .map((f) => JSON.parse(readFileSync(join(dir, f), 'utf8')))
    .filter((r) => existsSync(join(SITE_ROOT, 'cve', r.id, 'index.html')));
}

/** The published (generated) JSON for a CVE, from the served tree. */
export function publishedJson(id) {
  return JSON.parse(readFileSync(join(SITE_ROOT, 'cves', `${id}.json`), 'utf8'));
}

/** The theme the project should render: dark only in chromium-dark (see `test` above). */
export const projectTheme = (info) => (info.project.use?.colorScheme === 'dark' ? 'dark' : 'light');

/** Answer a record's questions in array order (follow-ups appear as earlier answers unlock them). */
export const UNKNOWN_LABEL = /^I don.t know$/;
export function optionLabel(record, qid, value) {
  const q = record.questions.find((x) => x.id === qid);
  return value === 'unknown' ? UNKNOWN_LABEL : q.options.find((o) => o.value === value).label;
}
export async function answerAll(page, record, answers, prefix = '') {
  for (const q of record.questions) {
    if (!(q.id in answers)) continue;
    const fs = page.locator(`[id="${prefix}question-${q.id}"]`);
    await expect(fs, `${prefix}${q.id} visible before answering`).toBeVisible();
    const label = optionLabel(record, q.id, answers[q.id]);
    await fs.getByLabel(label, { exact: typeof label === 'string' }).check();
  }
}

/** First testCase per verdict, across all records: { verdict: { record, answers } }. */
export function verdictPaths() {
  const out = {};
  for (const r of cveRecords()) for (const tc of r.testCases) out[tc.expect] ??= { record: r, answers: tc.answers };
  return out;
}

export const OPTION_UNKNOWN_LABEL = /I don.t know/i;

/**
 * Instrument a page before any script runs: record CSP violations and any use of the
 * HTML-string DOM APIs (PLAN.md §2 rule 5), so tests can assert on them afterwards.
 */
export async function instrument(page) {
  await page.addInitScript(() => {
    const w = window;
    w.__qa = { csp: [], htmlApis: [] };
    document.addEventListener('securitypolicyviolation', (e) => {
      w.__qa.csp.push(`${e.violatedDirective} blocked ${e.blockedURI || 'inline'} at ${e.sourceFile}:${e.lineNumber}`);
    });
    const trap = (proto, prop) => {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d) return;
      if (d.set) {
        Object.defineProperty(proto, prop, { ...d, set(v) { w.__qa.htmlApis.push(prop); return d.set.call(this, v); } });
      } else if (typeof d.value === 'function') {
        Object.defineProperty(proto, prop, { ...d, value(...a) { w.__qa.htmlApis.push(prop); return d.value.apply(this, a); } });
      }
    };
    trap(Element.prototype, 'innerHTML');
    trap(Element.prototype, 'outerHTML');
    trap(Element.prototype, 'insertAdjacentHTML');
    trap(ShadowRoot.prototype, 'innerHTML');
    trap(Document.prototype, 'write');
    trap(Document.prototype, 'writeln');
    trap(Range.prototype, 'createContextualFragment');
  });
}

export async function qaFindings(page) {
  return page.evaluate(() => window.__qa ?? { csp: [], htmlApis: [] });
}
