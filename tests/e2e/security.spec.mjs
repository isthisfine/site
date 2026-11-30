// Runtime security checks (PLAN.md §2, §6, §10.2), against the served build with production headers.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test, expect, ROOT, pagePaths, cveRecords, instrument, qaFindings } from './helpers.mjs';

const { compileSchema } = await import(pathToFileURL(join(ROOT, 'schema', 'jsonschema.mjs')).href);

const CSP_DIRECTIVES = {
  'default-src': "'none'", 'script-src': "'self'", 'style-src': "'self'", 'img-src': "'self' data:",
  'connect-src': "'self'", 'font-src': "'self'", 'manifest-src': "'self'", 'base-uri': "'none'",
  'form-action': "'none'", 'frame-ancestors': "'none'",
};
const parseCsp = (s) => Object.fromEntries(String(s).split(';').map((d) => d.trim()).filter(Boolean)
  .map((d) => { const [k, ...v] = d.split(/\s+/); return [k.toLowerCase(), v.join(' ')]; }));

for (const path of pagePaths()) {
  test.describe(`page ${path}`, () => {
    test('loads only same-origin resources, with no CSP violations or HTML-string DOM APIs', async ({ page, baseURL }) => {
      const origin = new URL(baseURL).origin;
      const offenders = [];
      const failures = [];
      page.on('request', (req) => {
        const u = req.url();
        if (u.startsWith('data:') || u.startsWith('blob:')) return;
        if (new URL(u).origin !== origin) offenders.push(u);
      });
      page.on('requestfailed', (req) => failures.push(`${req.url()} ${req.failure()?.errorText}`));
      const consoleErrors = [];
      // Errors, plus header-policy warnings (I13: Chromium warns on Permissions-Policy features it doesn't know).
      page.on('console', (m) => {
        if (m.type() === 'error' || /Permissions-Policy|Unrecognized feature|Content-Security-Policy|Content Security Policy/i.test(m.text())) consoleErrors.push(`${m.type()}: ${m.text()}`);
      });
      page.on('pageerror', (e) => consoleErrors.push(`pageerror: ${e.message}`));
      await instrument(page);
      const res = await page.goto(path, { waitUntil: 'networkidle' });
      expect(res.status(), 'page status').toBeLessThan(400);
      const qa = await qaFindings(page);
      expect(offenders, 'third-party requests').toEqual([]);
      expect(qa.csp, 'CSP violations').toEqual([]);
      expect(qa.htmlApis, 'innerHTML-family APIs used at runtime').toEqual([]);
      expect(consoleErrors, 'console errors').toEqual([]);
      expect(failures.filter((f) => !/ERR_ABORTED/.test(f)), 'failed requests').toEqual([]);
    });

    test('rendered DOM: external links are safe, no inline handlers', async ({ page }) => {
      await page.goto(path, { waitUntil: 'networkidle' });
      const problems = await page.evaluate(() => {
        const out = [];
        for (const a of document.querySelectorAll('a[href]')) {
          const href = a.getAttribute('href');
          if (/^\s*javascript:/i.test(href)) out.push(`javascript: href ${href}`);
          let u;
          try { u = new URL(a.href); } catch { out.push(`bad href ${href}`); continue; }
          if (u.origin === location.origin || !/^https?:$/.test(u.protocol)) continue;
          if (['isthisfine.com', 'www.isthisfine.com'].includes(u.hostname)) continue;
          const rel = (a.getAttribute('rel') || '').split(/\s+/);
          if (a.getAttribute('target') !== '_blank' || !rel.includes('noopener') || !rel.includes('noreferrer')) {
            out.push(`external link without target=_blank rel="noopener noreferrer": ${href}`);
          }
        }
        for (const el of document.querySelectorAll('*')) {
          for (const at of el.getAttributeNames()) {
            // style attributes set through CSSOM (el.style.setProperty) are allowed by the CSP; the static
            // scan in tests/unit covers style="" in served HTML, and the CSP listener catches the rest.
            if (/^on/i.test(at)) out.push(`<${el.localName} ${at}>`);
          }
        }
        return out;
      });
      expect(problems).toEqual([]);
    });

    test('serves the production security headers', async ({ request }) => {
      const res = await request.get(path);
      const h = res.headers();
      const csp = parseCsp(h['content-security-policy']);
      for (const [k, v] of Object.entries(CSP_DIRECTIVES)) expect(csp[k], `CSP ${k}`).toBe(v);
      expect(Object.keys(csp).sort()).toEqual(Object.keys(CSP_DIRECTIVES).sort());
      expect(h['x-content-type-options']).toBe('nosniff');
      expect(h['referrer-policy']).toBe('no-referrer');
      expect(h['permissions-policy'], 'Permissions-Policy present').toBeTruthy();
      expect(h['access-control-allow-origin'], 'no CORS on HTML pages').toBeUndefined();
      expect(h['set-cookie']).toBeUndefined();
    });
  });
}

test.describe('scoped CORS (PLAN.md §6)', () => {
  const open = ['/cves/index.json', '/glossary.json', '/llms.txt', '/schema/cve.schema.json'];
  for (const r of cveRecords()) open.push(`/cves/${r.id}.json`, `/cves/${r.id}.xml`);
  for (const p of open) {
    test(`${p} allows any origin`, async ({ request }) => {
      const res = await request.get(p);
      expect(res.status()).toBe(200);
      expect(res.headers()['access-control-allow-origin']).toBe('*');
    });
  }
  for (const p of ['/', '/feed.xml', '/sitemap.xml', '/robots.txt', '/assets/js/engine.js', '/assets/css/site.css']) {
    test(`${p} has no CORS header`, async ({ request }) => {
      const res = await request.get(p);
      expect(res.status()).toBe(200);
      expect(res.headers()['access-control-allow-origin']).toBeUndefined();
    });
  }
});

test.describe('content types', () => {
  const types = { '/cves/index.json': /application\/json/, '/glossary.json': /application\/json/,
    '/schema/cve.schema.json': /application\/(schema\+)?json/,
    '/llms.txt': /text\/plain/, '/robots.txt': /text\/plain/, '/feed.xml': /(application\/atom\+xml|xml)/,
    '/sitemap.xml': /xml/, '/assets/js/engine.js': /(text|application)\/javascript/, '/assets/css/site.css': /text\/css/ };
  for (const [p, re] of Object.entries(types)) {
    test(`${p}`, async ({ request }) => {
      const res = await request.get(p);
      expect(res.headers()['content-type']).toMatch(re);
    });
  }
});

for (const record of cveRecords()) {
  test(`${record.id}: questionnaire answers never leave the browser`, async ({ page, baseURL }) => {
    const origin = new URL(baseURL).origin;
    await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
    const after = [];
    page.on('request', (req) => after.push(req));
    // Answer the first basic question with each option in turn.
    const q = record.questions.find((x) => !x.showIf);
    const group = page.getByRole('group').filter({ has: page.getByRole('radio') }).first();
    for (const radio of await group.getByRole('radio').all()) await radio.check();
    await page.waitForTimeout(300);
    for (const req of after) {
      expect(new URL(req.url()).origin, 'request after answering').toBe(origin);
      expect(req.method(), `${req.url()}`).toBe('GET');
      expect(req.postData()).toBeNull();
      expect(req.url(), 'answer ids in a URL').not.toContain(q.id);
    }
    // And nothing was written to cookies, storage or the address bar (privacy page promises all three).
    const state = await page.evaluate(() => ({
      cookie: document.cookie,
      local: Object.keys(localStorage), session: Object.keys(sessionStorage),
      url: location.href,
    }));
    expect(state.cookie).toBe('');
    expect(state.local.filter((k) => k !== 'itf-theme'), 'localStorage keys besides the theme').toEqual([]);
    expect(state.session).toEqual([]);
    expect(state.url).not.toContain(q.id);
    expect(new URL(state.url).search, 'answers in the query string').toBe('');
  });

  test(`${record.id}: the page says answers stay in this browser`, async ({ page }) => {
    await page.goto(`/cve/${record.id}/`, { waitUntil: 'networkidle' });
    await expect(page.getByText(/answers stay in this browser/i).first()).toBeVisible();
  });
}

// The host never serves its config or link files (Q4: /_headers was 404 on preview v3); the local server must agree,
// and none of them may hold anything worth leaking anyway.
test.describe('config and link files are never served', () => {
  for (const p of ['/_headers', '/_redirects', '/sf.jsonc', '/spacefast.config.ts', '/.spacefast/space.json', '/.spacefast/state.json', '/.gitignore']) {
    test(p, async ({ request }) => {
      const res = await request.get(p);
      expect(res.status(), p).toBe(404);
      expect(await res.text()).not.toMatch(/superpowers|tyler-team|apiBaseUrl|Access-Control-Allow-Origin/);
    });
  }
});

// Pre-launch (owner, PLAN.md §14): the live site is a drafts build until the real launch. Whatever the
// build, every draft must be flagged in the index, noindex with the banner, out of the sitemap and the
// site-wide feed, and flagged in its own per-CVE feed. Request-level only, so it doesn't depend on the page DOM.
test.describe('drafts are flagged and kept out of search', () => {
  test('index, pages, sitemap and feeds', async ({ request }) => {
    const index = await (await request.get('/cves/index.json')).json();
    const sitemap = await (await request.get('/sitemap.xml')).text();
    const feed = await (await request.get('/feed.xml')).text();
    const entries = (feed.match(/<entry>[\s\S]*?<\/entry>/g) ?? []);
    for (const e of index.cves) {
      const html = await (await request.get(`/cve/${e.id}/`)).text();
      const robots = html.match(/<meta\s+name=["']robots["']\s+content=["']([^"']*)["']/i)?.[1] ?? '';
      if (e.status === 'draft') {
        expect(robots, `${e.id} draft noindex`).toMatch(/noindex/);
        expect(html, `${e.id} draft banner in the stub`).toMatch(/Pending human review/i);
        expect(sitemap, `${e.id} draft in sitemap.xml`).not.toContain(e.id);
        // Lead's decision: the site-wide feed leaves drafts out, like the sitemap; per-CVE feeds stay, flagged.
        expect(entries.filter((x) => x.includes(e.id)), `${e.id} draft in feed.xml`).toEqual([]);
        const own = await (await request.get(`/cves/${e.id}.xml`)).text();
        expect(own, `${e.id}.xml flagged as a draft`).toMatch(/draft|awaiting human review/i);
      } else {
        expect(robots, `${e.id} published page is indexable`).not.toMatch(/noindex/);
        expect(sitemap, `${e.id} published in sitemap.xml`).toContain(`/cve/${e.id}/`);
        expect(entries.some((x) => x.includes(e.id)), `${e.id} published in feed.xml`).toBe(true);
      }
    }
  });
});

// The reader-facing record schema (TASKS S1-S3, PLAN.md §14): served like the data it describes, and every
// served record points at it with "$schema" as its first key. Request-level, so it covers any build.
test.describe('published CVE record schema', () => {
  const SCHEMA_PATH = '/schema/cve.schema.json';
  const SCHEMA_URL = `https://isthisfine.com${SCHEMA_PATH}`;

  test('served as JSON with the data headers (CORS *, CORP cross-origin), verbatim from schema/', async ({ request }) => {
    const res = await request.get(SCHEMA_PATH, { headers: { origin: 'https://example.org' } });
    expect(res.status()).toBe(200);
    const h = res.headers();
    expect(h['content-type']).toMatch(/application\/(schema\+)?json/);
    expect(h['access-control-allow-origin']).toBe('*');
    expect(h['cross-origin-resource-policy']).toBe('cross-origin');
    expect(h['x-content-type-options']).toBe('nosniff');
    // Same caching as the records it describes.
    const rec = await request.get('/cves/index.json');
    expect(h['cache-control'], 'cache-control matches /cves/index.json').toBe(rec.headers()['cache-control']);
    const body = await res.text();
    expect(body, 'byte-identical to schema/cve.published.schema.json')
      .toBe(readFileSync(join(ROOT, 'schema', 'cve.published.schema.json'), 'utf8'));
    expect(JSON.parse(body).$id).toBe(SCHEMA_URL);
  });

  test('every /cves/<ID>.json starts with "$schema" pointing at it, and validates against the served schema', async ({ request }) => {
    const schema = await (await request.get(SCHEMA_PATH)).json();
    const validate = compileSchema(schema);
    const index = await (await request.get('/cves/index.json')).json();
    // A --no-drafts build has no records yet (nothing is published before the launch).
    test.skip(index.cves.length === 0, 'no records in this build');
    for (const e of index.cves) {
      const res = await request.get(e.json);
      expect(res.status(), e.json).toBe(200);
      const record = await res.json();
      expect(Object.keys(record)[0], `${e.id}: first key`).toBe('$schema');
      expect(record.$schema, `${e.id}: $schema`).toBe(SCHEMA_URL);
      expect(record.$schema).toBe(schema.$id);
      expect(validate(record).errors, `${e.id}: served record vs served schema`).toEqual([]);
    }
    // index.json and the glossary are out of scope (PLAN.md §14): they don't claim this schema.
    expect(index.$schema).toBeUndefined();
  });

  test('/agents/ and llms.txt link to it; the sitemap and feeds leave it out', async ({ request }) => {
    const agents = await (await request.get('/agents/')).text();
    expect(agents).toContain(`href="${SCHEMA_PATH}"`);
    const llms = await (await request.get('/llms.txt')).text();
    expect(llms).toContain(`(${SCHEMA_URL})`);
    expect(await (await request.get('/sitemap.xml')).text()).not.toContain('/schema/');
    expect(await (await request.get('/feed.xml')).text()).not.toContain('/schema/');
  });
});
