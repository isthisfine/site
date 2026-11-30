// Tooling's own tests: generator, templates and derived output, run against fictional fixtures
// in tools/test/fixtures/data (CVE-2099-*), never against data/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, generate, isGeneratedPath } from '../generate.mjs';
import { escapeHtml, markupToHtml, markupToText, safeHref, truncate } from '../lib/html.mjs';
import { composeAgentPrompt, publishedRecord } from '../lib/derive.mjs';
import { initials } from '../templates/reviewers.mjs';
import { MEGAPHONE_PATH } from '../templates/hall-of-hype.mjs';
import { hypeRanking } from '../templates/hall-of-hype.mjs';

const FIXTURES = fileURLToPath(new URL('./fixtures/data', import.meta.url));

test('isGeneratedPath covers exactly the generated outputs', () => {
  for (const p of ['cve/CVE-2024-6387/index.html', 'cves/index.json', 'cves/CVE-2024-6387.json', 'cves/CVE-2024-6387.xml', 'glossary.json', 'feed.xml', 'sitemap.xml', 'reviewers/index.html', 'hall-of-hype/index.html']) {
    assert.ok(isGeneratedPath(p), p);
  }
  for (const p of ['index.html', 'llms.txt', 'learn/index.html', 'assets/js/labels.js', 'cve/index.html', 'cves/notes.txt', 'assets/reviewers/x.jpg', '_headers']) {
    assert.ok(!isGeneratedPath(p), p);
  }
});

test('build output passes published-mode validation', async () => {
  const { publishedErrors } = await build({ dataDir: FIXTURES, drafts: true });
  assert.deepEqual(publishedErrors, []);
});

test('production build: published + retracted pages, retracted left out of the index, drafts left out entirely', async () => {
  const { files } = await build({ dataDir: FIXTURES });
  assert.ok(files.has('cve/CVE-2099-0001/index.html'));
  assert.ok(files.has('cve/CVE-2099-0003/index.html'), 'retracted page stays up');
  assert.ok(!files.has('cve/CVE-2099-0002/index.html'), 'draft not built without --drafts');
  const index = JSON.parse(files.get('cves/index.json'));
  assert.deepEqual(index.cves.map((c) => c.id), ['CVE-2099-0001']);
  assert.equal(index.count, 1);
  assert.ok(!files.get('sitemap.xml').includes('CVE-2099-0002'));
  assert.ok(files.get('cve/CVE-2099-0003/index.html').includes('banner--retracted'));
});

test('--drafts build adds drafts with noindex, and they stay out of the sitemap', async () => {
  const { files } = await build({ dataDir: FIXTURES, drafts: true });
  const page = files.get('cve/CVE-2099-0002/index.html');
  assert.match(page, /<meta name="robots" content="noindex">/);
  assert.match(page, /Pending human review/);
  assert.ok(!files.get('cve/CVE-2099-0001/index.html').includes('noindex'));
  const index = JSON.parse(files.get('cves/index.json'));
  assert.ok(index.cves.some((c) => c.id === 'CVE-2099-0002' && c.status === 'draft'));
  assert.ok(!files.get('sitemap.xml').includes('CVE-2099-0002'));
  // Feeds flag drafts (pre-launch live site is a drafts build, PLAN §14); published entries aren't flagged.
  // Site feed leaves drafts out (like the sitemap); the draft's own feed keeps them, flagged (PLAN §14).
  assert.ok(!files.get('feed.xml').includes('CVE-2099-0002'), 'no drafts in /feed.xml');
  const own = files.get('cves/CVE-2099-0002.xml');
  assert.match(own, /Drafted by [^<]*\[draft, pending human review\]<\/title>/);
  assert.match(own, /<category term="draft"/);
  assert.ok(!files.get('cves/CVE-2099-0001.xml').includes('[draft'), 'published record not flagged');
  assert.match(page, /data-status="draft"/);
});

test('index entries carry the collapsed-block byline and hype score (V5/V6)', async () => {
  const { files } = await build({ dataDir: FIXTURES, drafts: true });
  const { cves } = JSON.parse(files.get('cves/index.json'));
  const reviewers = JSON.parse(readFileSync(join(FIXTURES, 'reviewers.json'), 'utf8'));
  const name = (id) => reviewers.find((r) => r.id === id).displayName;
  const byId = Object.fromEntries(cves.map((c) => [c.id, c]));
  for (const c of cves) {
    const rec = JSON.parse(files.get(`cves/${c.id}.json`));
    const want = rec.review.lastUpdatedBy ?? rec.review.draftedBy;
    assert.deepEqual(c.author, { id: want, displayName: name(want) }, c.id);
  }
  assert.deepEqual(byId['CVE-2099-0001'].fun, { lameNameScore: 4 }, 'named and scored: score only, no roast or stickers');
  assert.equal('fun' in byId['CVE-2099-0002'], false, 'no trade name, no fun');
  assert.equal(typeof byId['CVE-2099-0001'].official.baseScore, 'number', 'official stays flat for home.js');
});

test('generated pages default to the light colour scheme', async () => {
  const { files } = await build({ dataDir: FIXTURES, drafts: true });
  for (const p of ['cve/CVE-2099-0001/index.html', 'reviewers/index.html', 'hall-of-hype/index.html']) {
    assert.match(files.get(p), /<meta name="color-scheme" content="light">/, p);
  }
});

test('published JSON strips testCases and derives review, agentPrompt.text and reviewers', async () => {
  const { files } = await build({ dataDir: FIXTURES });
  const rec = JSON.parse(files.get('cves/CVE-2099-0001.json'));
  assert.equal(rec.testCases, undefined);
  assert.equal(rec.review.publishedBy, 'sam-admin');
  assert.equal(rec.review.staleAfterDays, 90);
  assert.ok(rec.agentPrompt.text.endsWith('Full details: https://isthisfine.com/cves/CVE-2099-0001.json'));
  assert.match(rec.agentPrompt.text, /- q-run: /);
  assert.ok(!rec.agentPrompt.text.includes('Examplebleed') || !rec.agentPrompt.text.includes(rec.fun.roast), 'fun never reaches the prompt');
  assert.equal(rec.reviewers['sam-admin'].displayName, 'Sam Admin');
  const keys = Object.keys(rec);
  assert.equal(keys[keys.indexOf('history') + 1], 'review');
});

test('agent prompt footer is the shared template, unchanged', () => {
  const footer = readFileSync(fileURLToPath(new URL('../templates/agent-footer.txt', import.meta.url)), 'utf8').trim();
  const rec = JSON.parse(readFileSync(join(FIXTURES, 'cves', 'CVE-2099-0001.json'), 'utf8'));
  assert.ok(composeAgentPrompt(rec).endsWith(footer.replace('{jsonUrl}', 'https://isthisfine.com/cves/CVE-2099-0001.json')));
  assert.match(footer, /^Use only read-only checks\./);
});

test('output is escaped: data text never becomes markup', async () => {
  const { files } = await build({ dataDir: FIXTURES });
  const page = files.get('cve/CVE-2099-0001/index.html');
  assert.ok(!page.includes('bug <script>'), 'title is escaped');
  assert.ok(page.includes('bug &lt;script&gt;'));
  assert.equal((page.match(/<script\b/g) || []).length, 3, 'only the three script tags of the shell');
  assert.ok(!/\sstyle=|\son[a-z]+=/i.test(page));
});

test('mini-markup renders only the allowlisted forms', () => {
  const refs = [{ id: 'a', title: 'A "ref"', url: 'https://example.org/a?x=1&y=2' }];
  const out = String(markupToHtml('**b** `<i>` [[ref:a]] [[ref:missing]] {{term:rce|shown}} <img src=x onerror=alert(1)>', { references: refs }));
  assert.match(out, /<strong>b<\/strong>/);
  assert.match(out, /<code>&lt;i&gt;<\/code>/);
  assert.match(out, /href="https:\/\/example.org\/a\?x=1&amp;y=2" target="_blank" rel="noopener noreferrer"/);
  assert.match(out, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.ok(out.includes('shown'));
  assert.ok(!out.includes('missing'));
  assert.equal(markupToText('A **b** [[ref:a]] {{term:rce|c}}.'), 'A b c.');
  assert.equal(safeHref('javascript:alert(1)'), null);
  assert.equal(safeHref('http://example.org'), null);
  assert.equal(escapeHtml('<a href="x">&'), '&lt;a href=&quot;x&quot;&gt;&amp;');
  assert.equal(truncate('one two three four', 10), 'one two…');
});

test('feeds are valid-looking Atom with one entry per history entry, newest first', async () => {
  const { files } = await build({ dataDir: FIXTURES });
  const feed = files.get('cves/CVE-2099-0003.xml');
  assert.match(feed, /^<\?xml version="1.0" encoding="UTF-8"\?>\n<feed xmlns="http:\/\/www.w3.org\/2005\/Atom">/);
  const ids = [...feed.matchAll(/<id>tag:isthisfine.com,2026:CVE-2099-0003\/history\/(\d+)<\/id>/g)].map((m) => m[1]);
  assert.deepEqual(ids, ['2', '1', '0']);
  assert.match(feed, /Retracted by Sam Admin/);
  const site = files.get('feed.xml');
  assert.ok(site.includes('CVE-2099-0001 (Examplebleed): Published by Sam Admin'));
});

test('reviewers page and Hall of Hype', async () => {
  const { files } = await build({ dataDir: FIXTURES });
  const rev = files.get('reviewers/index.html');
  assert.match(rev, /<li class="person" id="sam-admin">/);
  assert.match(rev, /<span class="ai-tag">AI agent<\/span>/);
  assert.match(rev, /href="https:\/\/www.linkedin.com\/in\/sam-admin-example" target="_blank" rel="noopener noreferrer"/);
  assert.equal(initials('Claude (AI agent team)'), 'C');
  assert.equal(initials('Sam Q. Admin'), 'SA');
  const hype = files.get('hall-of-hype/index.html');
  assert.match(hype, /Just for fun: this has no effect on your risk\./);
  assert.match(hype, /Lame Name Score 4 of 5:/);
  // Megaphones like the CVE pages (V6): 4 lit, 1 off, static SVG, no emoji, no style attributes.
  assert.match(hype, /<span class="hype__meter" aria-hidden="true">/);
  assert.equal((hype.match(/<svg class="icon is-on" viewBox="0 0 24 24" aria-hidden="true" focusable="false">/g) || []).length, 4);
  assert.equal((hype.match(/<svg class="icon is-off"/g) || []).length, 1);
  assert.ok(!/🎺|trumpet/i.test(hype), 'no trumpets left');
  assert.ok(!/\sstyle=/.test(hype));
  assert.match(hype, /The hype score runs from one to five\./);
  const icons = readFileSync(new URL('../../site/assets/js/icons.js', import.meta.url), 'utf8');
  assert.ok(icons.includes(`'megaphone': ["${MEGAPHONE_PATH}"]`), 'MEGAPHONE_PATH matches icons.js');
  const recs = [
    { id: 'CVE-1', tradeName: 'A', fun: { lameNameScore: 2 }, official: { publishedAt: '2024-01-01' } },
    { id: 'CVE-2', tradeName: 'B', fun: { lameNameScore: 5 }, official: { publishedAt: '2020-01-01' } },
    { id: 'CVE-3', tradeName: 'C', fun: { lameNameScore: 2 }, official: { publishedAt: '2025-01-01' } },
    { id: 'CVE-4', fun: { lameNameScore: 5 }, official: { publishedAt: '2025-01-01' } },
  ];
  assert.deepEqual(hypeRanking(recs).map((r) => r.id), ['CVE-2', 'CVE-3', 'CVE-1']);
});

test('generate --out is deterministic across runs', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'itf-gen-test-'));
  try {
    const a = await generate({ dataDir: FIXTURES, outDir: join(tmp, 'a'), quiet: true, drafts: true });
    const b = await generate({ dataDir: FIXTURES, outDir: join(tmp, 'b'), quiet: true, drafts: true });
    assert.deepEqual([...a.files.keys()], [...b.files.keys()]);
    for (const [k, v] of a.files) assert.equal(v, b.files.get(k), k);
    const again = await generate({ dataDir: FIXTURES, outDir: join(tmp, 'a'), quiet: true, drafts: true });
    assert.equal(again.written.length, 0, 'second run over the same dir writes nothing');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('publishedRecord never leaks reviewer fields beyond the public card', () => {
  const rec = JSON.parse(readFileSync(join(FIXTURES, 'cves', 'CVE-2099-0001.json'), 'utf8'));
  const reviewers = [
    { id: 'claude', kind: 'ai', displayName: 'C', linkedinUrl: null, gravatarUrl: null, avatar: null, profileSource: 'manual', refreshedAt: '2026-01-01T00:00:00Z', secret: 'x' },
    { id: 'sam-admin', kind: 'human', displayName: 'S', linkedinUrl: null, gravatarUrl: null, avatar: 'assets/reviewers/sam-admin.jpg', profileSource: 'manual', refreshedAt: '2026-01-01T00:00:00Z' },
  ];
  const out = publishedRecord(rec, reviewers);
  assert.deepEqual(Object.keys(out.reviewers.claude).sort(), ['avatar', 'displayName', 'gravatarUrl', 'kind', 'linkedinUrl', 'page']);
  assert.equal(out.reviewers['sam-admin'].avatar, 'assets/reviewers/sam-admin.jpg');
});
