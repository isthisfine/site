#!/usr/bin/env node
// Q4 live check: anonymous GETs against a deployed host, compared with site/_headers and site/robots.txt.
// Usage: node tests/live/headers.mjs https://isthisfine.com            (production, after promotion)
//        node tests/live/headers.mjs https://<public-preview-host> --preview   (expects noindex)
//        add --launched once the owner's real launch removes the drafts: any draft then fails.
// Pre-launch (owner, PLAN.md §14): production may be a drafts build. Drafts must then be flagged
// (status "draft" in /cves/index.json), carry noindex and the "Pending human review" banner, stay out
// of /sitemap.xml and /feed.xml, and have their own /cves/<ID>.xml flagged as a draft.
// The record schema (/schema/cve.schema.json) is checked once the deployed records carry "$schema".
// Read-only: plain fetch, no cookies, no credentials, never calls the Spacefast CLI. Not part of `npm run check`.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cspSourceProblems } from '../unit/csp-policy.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const base = (process.argv[2] ?? '').replace(/\/+$/, '');
const preview = process.argv.includes('--preview');
const launched = process.argv.includes('--launched');
if (!/^(https:\/\/[a-z0-9.-]+|http:\/\/(localhost|127\.0\.0\.1):\d+)$/i.test(base)) {
  console.error('usage: node tests/live/headers.mjs https://host [--preview] [--launched]');
  process.exit(2);
}

// Expected headers straight from site/_headers, so this never drifts from the source.
function parseHeaders(text) {
  const blocks = [];
  for (const line of text.split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) blocks.push({ pattern: line.trim(), headers: {} });
    else {
      const i = line.indexOf(':');
      blocks.at(-1).headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
    }
  }
  return blocks;
}
const BLOCKS = parseHeaders(readFileSync(join(ROOT, 'site', '_headers'), 'utf8'));
const expectedFor = (path) => Object.assign({}, ...BLOCKS.filter((b) => new RegExp(`^${b.pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(path)).map((b) => b.headers));
const norm = (v) => (v ?? '').split(/[;,]/).map((d) => d.trim().replace(/\s+/g, ' ')).filter(Boolean).sort().join('; ');

const UA = 'isthisfine-qa-live-check/1.0';
let failures = 0;
const fail = (path, msg) => { failures++; console.log(`  FAIL ${path}: ${msg}`); };
const ok = (path, msg) => console.log(`  ok   ${path}: ${msg}`);

async function get(path, extra = {}) {
  const res = await fetch(base + path, { redirect: 'manual', headers: { 'user-agent': UA, ...extra } });
  return { res, body: await res.text() };
}

const PAGES = ['/', '/learn/', '/privacy/', '/agents/', '/hall-of-hype/', '/reviewers/'];
const PUBLIC_DATA = ['/cves/index.json', '/glossary.json', '/llms.txt'];

console.log(`Live header check: ${base}${preview ? ' (preview)' : ''}`);

function checkHeaders(path, res, body) {
  const h = res.headers;
  const want = expectedFor(path);
  for (const [name, value] of Object.entries(want)) {
    const got = name === 'permissions-policy' ? h.get(name) : h.get(name);
    if (name === 'permissions-policy') {
      // The platform may add its own policy; ours must be fully present.
      const have = new Set(norm(got).split('; '));
      const missing = norm(value).split('; ').filter((d) => !have.has(d));
      missing.length ? fail(path, `permissions-policy missing ${missing.join(', ')}`) : ok(path, 'permissions-policy');
    } else if (name === 'content-security-policy' && norm(got) !== norm(value)) {
      // CLAUDE.md rule 3: the host may add PLAN.md §2 rule 3 hosts (I10b, closed by the owner). Ours must still be
      // there directive by directive, and every extra source must pass the same guard as the repo CSPs.
      const dirs = (c) => new Map((c ?? '').split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
      const mine = dirs(value), theirs = dirs(got);
      const lost = [...mine].filter(([k, v]) => !theirs.has(k) || v.some((x) => !theirs.get(k).includes(x)));
      const bad = cspSourceProblems(got);
      const added = [...theirs].flatMap(([k, v]) => v.filter((x) => !(mine.get(k) ?? mine.get('default-src') ?? []).includes(x)).map((x) => `${k} ${x}`));
      if (lost.length) fail(path, `CSP dropped or changed our directives: ${lost.map(([k]) => k).join(', ')}`);
      else if (bad.length) fail(path, `CSP widened beyond PLAN.md §2 rule 3:\n         ${bad.join('\n         ')}`);
      else ok(path, `content-security-policy (host added only allowed sources: ${added.join(', ') || 'none'})`);
    } else if (norm(got) !== norm(value)) fail(path, `${name}\n         got:  ${got}\n         want: ${value}`);
    else ok(path, name);
  }
  if (!PUBLIC_DATA.some((p) => p === path) && !/^\/(cves|schema)\//.test(path) && h.get('access-control-allow-origin')) fail(path, 'CORS header on a path that should not have one');
  const robots = h.get('x-robots-tag') ?? '';
  if (preview !== /noindex/i.test(robots)) fail(path, `x-robots-tag "${robots}" (expected ${preview ? 'noindex' : 'none'})`);
  if (/html/.test(h.get('content-type') ?? '') && /__spacefast|<!-- \/?spacefast:/.test(body)) fail(path, 'platform injection in the HTML body (I10)');
  console.log(`       cache-control: ${h.get('cache-control')}`);
}

for (const path of [...PAGES, ...PUBLIC_DATA, '/assets/css/site.css']) {
  const { res, body } = await get(path);
  if (res.status !== 200) { fail(path, `status ${res.status}`); continue; }
  checkHeaders(path, res, body);
}

// Cross-origin reads by agents (PLAN.md §6, I11).
for (const path of [...PUBLIC_DATA, '/cves/CVE-2021-44228.json']) {
  const { res } = await get(path, { origin: 'https://example.org' });
  if (res.status === 404 && path.endsWith('.json') && path !== '/cves/index.json') { ok(path, 'not published (skipped)'); continue; }
  if (res.status !== 200) fail(path, `status ${res.status} with an Origin header`);
  else if (res.headers.get('access-control-allow-origin') !== '*') fail(path, `access-control-allow-origin "${res.headers.get('access-control-allow-origin')}"`);
  else ok(path, 'CORS *');
}

// Drafts (pre-launch): flagged, noindex, banner, out of the sitemap. After launch: none at all.
{
  const { res, body } = await get('/cves/index.json');
  let entries = [];
  try { entries = JSON.parse(body).cves ?? []; } catch { fail('/cves/index.json', `not JSON (status ${res.status})`); }
  const drafts = entries.filter((e) => e.status === 'draft');
  const { body: sitemap } = await get('/sitemap.xml');
  const { body: feed } = await get('/feed.xml');
  if (launched && drafts.length) fail('/cves/index.json', `${drafts.length} draft(s) listed after launch: ${drafts.map((d) => d.id).join(', ')}`);
  else if (!drafts.length) ok('/cves/index.json', `${entries.length} record(s), no drafts`);
  else ok('/cves/index.json', `pre-launch: ${drafts.length} of ${entries.length} record(s) are drafts`);
  for (const d of drafts) {
    const path = `/cve/${d.id}/`;
    const page = await get(path);
    const robots = page.body.match(/<meta\s+name=["']robots["']\s+content=["']([^"']*)["']/i)?.[1] ?? '';
    if (page.res.status !== 200) fail(path, `draft page status ${page.res.status}`);
    else if (!/noindex/i.test(robots) && !/noindex/i.test(page.res.headers.get('x-robots-tag') ?? '')) fail(path, 'draft without noindex');
    else if (!/pending (human )?review/i.test(page.body)) fail(path, 'draft without the "Pending human review" banner');
    else ok(path, 'draft: noindex + banner');
    if (sitemap.includes(d.id)) fail('/sitemap.xml', `lists draft ${d.id}`);
    if (feed.includes(d.id)) fail('/feed.xml', `lists draft ${d.id}`);
    const own = await get(`/cves/${d.id}.xml`);
    if (own.res.status !== 200 || !/draft|awaiting human review/i.test(own.body)) fail(`/cves/${d.id}.xml`, `draft feed missing or not flagged (status ${own.res.status})`);
  }
  for (const e of entries.filter((x) => x.status !== 'draft')) if (!sitemap.includes(`/cve/${e.id}/`)) fail('/sitemap.xml', `missing published ${e.id}`);
  if (drafts.length) ok('/sitemap.xml + /feed.xml', 'no drafts listed; per-CVE draft feeds flagged');
}

// Published record schema (TASKS S1-S3). Gated on the deployed version rather than a flag: if the deployed
// records carry "$schema", the schema must be served with the data headers; if none do, this version
// predates S2 and a 404 is expected until the next promote.
{
  const SCHEMA_PATH = '/schema/cve.schema.json';
  const SCHEMA_URL = `https://isthisfine.com${SCHEMA_PATH}`;
  let entries = [];
  try { entries = JSON.parse((await get('/cves/index.json')).body).cves ?? []; } catch { /* reported above */ }
  const pointers = [];
  for (const e of entries) {
    const { res, body } = await get(`/cves/${e.id}.json`);
    let rec = null;
    try { rec = JSON.parse(body); } catch { fail(`/cves/${e.id}.json`, `not JSON (status ${res.status})`); continue; }
    if (!('$schema' in rec)) { pointers.push(false); continue; }
    pointers.push(true);
    if (Object.keys(rec)[0] !== '$schema') fail(`/cves/${e.id}.json`, '"$schema" is not the first key');
    else if (rec.$schema !== SCHEMA_URL) fail(`/cves/${e.id}.json`, `$schema "${rec.$schema}" (want ${SCHEMA_URL})`);
  }
  const withSchema = pointers.filter(Boolean).length;
  const { res, body } = await get(SCHEMA_PATH, { origin: 'https://example.org' });
  if (withSchema && withSchema !== pointers.length) fail('/cves/*.json', `only ${withSchema} of ${pointers.length} record(s) carry "$schema"`);
  if (!withSchema) {
    if (res.status === 404) ok(SCHEMA_PATH, `404 and no record carries "$schema": this version predates S2 (skipped until the next promote)`);
    else if (res.status === 200) fail(SCHEMA_PATH, 'served, but no record points to it with "$schema"');
    else fail(SCHEMA_PATH, `status ${res.status}`);
  } else if (res.status !== 200) fail(SCHEMA_PATH, `status ${res.status}, but ${withSchema} record(s) point to it`);
  else {
    ok('/cves/*.json', `${withSchema} record(s) start with "$schema": ${SCHEMA_URL}`);
    checkHeaders(SCHEMA_PATH, res, body);
    const h = res.headers;
    if (!/^application\/(schema\+)?json\b/.test(h.get('content-type') ?? '')) fail(SCHEMA_PATH, `content-type "${h.get('content-type')}"`);
    if (h.get('access-control-allow-origin') !== '*') fail(SCHEMA_PATH, `access-control-allow-origin "${h.get('access-control-allow-origin')}" with an Origin header`);
    else ok(SCHEMA_PATH, 'CORS * with an Origin header');
    const dataCache = (await get('/cves/index.json')).res.headers.get('cache-control');
    if (h.get('cache-control') !== dataCache) fail(SCHEMA_PATH, `cache-control "${h.get('cache-control')}" differs from /cves/index.json "${dataCache}"`);
    else ok(SCHEMA_PATH, 'same cache-control as the data');
    let schema = null;
    try { schema = JSON.parse(body); } catch { fail(SCHEMA_PATH, 'not JSON'); }
    if (schema && schema.$id !== SCHEMA_URL) fail(SCHEMA_PATH, `$id "${schema.$id}"`);
    else if (schema) {
      const local = readFileSync(join(ROOT, 'site', 'schema', 'cve.schema.json'), 'utf8');
      ok(SCHEMA_PATH, `$id matches${body === local ? ', identical to site/schema/cve.schema.json' : ' (differs from the local site/schema copy: a newer local version?)'}`);
    }
  }
}

// robots.txt is ours (preview hosts serve the platform's own).
{
  const { res, body } = await get('/robots.txt');
  const want = readFileSync(join(ROOT, 'site', 'robots.txt'), 'utf8');
  if (preview) ok('/robots.txt', `preview (status ${res.status}, not compared)`);
  else if (res.status !== 200 || body.trim() !== want.trim()) fail('/robots.txt', `status ${res.status}; body differs from site/robots.txt`);
  else ok('/robots.txt', 'matches site/robots.txt');
}

// 404s: unknown paths get our page; config and link files are never served.
// Dot-paths: the production edge answers every /.<anything> with its own generic 403, whether or not the
// file exists (lead, v12 go-live). That's fine as long as nothing of the file comes back, so a dot-path
// passes on our 404 or on a 403 that leaks nothing (no line of site/.gitignore, no JSON, no config words).
const GITIGNORE_LINES = readFileSync(join(ROOT, 'site', '.gitignore'), 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
const leaks = (body) => /superpowers|apiBaseUrl|tyler-team|is-this-fine|"space(Id|Slug)?"\s*:/.test(body) || /^\s*[{[]/.test(body) || GITIGNORE_LINES.some((l) => body.includes(l));
for (const path of ['/.spacefast/space.json', '/.gitignore', '/.qa-no-such-dotfile']) {
  const { res, body } = await get(path);
  if (leaks(body)) fail(path, `status ${res.status} and the body leaks the file or config`);
  else if (res.status === 403) ok(path, `403 from the edge (${body.length} bytes, nothing leaked)`);
  else if (res.status === 404) ok(path, '404, nothing leaked');
  else fail(path, `status ${res.status} (want 404, or a 403 that leaks nothing)`);
}
for (const path of ['/does-not-exist-qa/', '/cve/CVE-1999-0000/', '/_headers', '/_redirects', '/sf.jsonc']) {
  const { res, body } = await get(path);
  if (res.status !== 404) fail(path, `status ${res.status} (want 404)`);
  else if (!/Page not found/.test(body) || !/noindex/.test(body) || (body.match(/<h1\b/g) ?? []).length !== 1) fail(path, '404 body is not our page (one h1, noindex)');
  else if (/superpowers|apiBaseUrl|tyler-team/.test(body)) fail(path, 'leaks config');
  else ok(path, '404, our page');
}
{
  const { res } = await get('/404.html');
  const loc = res.headers.get('location');
  if (res.status >= 300 && res.status < 400 && loc) {
    const next = await get(new URL(loc, base + '/').pathname);
    console.log(`  info /404.html: ${res.status} -> ${loc} -> ${next.res.status}${next.res.status === 200 ? ' (soft 404; noindex ' + (/noindex/.test(next.body) ? 'present' : 'MISSING') + ')' : ''}`);
    if (!/noindex/.test(next.body)) fail('/404', 'no noindex');
  } else console.log(`  info /404.html: ${res.status}`);
}

console.log(failures ? `\n${failures} failure(s)` : '\nall live checks passed');
process.exit(failures ? 1 : 0);
