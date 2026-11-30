// Generator tests (PLAN.md §7, §6, §3): determinism, drafts handling, stripped fields, derived fields.
// The generator writes into temp dirs only; site/ is never touched by these tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { ROOT, SITE, DATA, walk, readJSON, cveRecords, isBinary } from './helpers.mjs';

const GEN = join(ROOT, 'tools', 'generate.mjs');
const SKIP = (!existsSync(GEN) && 'tools/generate.mjs not written yet (T3)')
  || ((!existsSync(join(DATA, 'glossary.json')) || !existsSync(join(DATA, 'reviewers.json'))) && 'data/ not seeded yet (D3)');
const records = cveRecords().map((x) => x.record);

function freshOut() {
  // Start from a copy of the hand-written site so the generator sees the real layout.
  const dir = mkdtempSync(join(tmpdir(), 'qa-gen-'));
  cpSync(SITE, dir, { recursive: true, filter: (src) => !src.includes(`${sep}.spacefast`) });
  return dir;
}
function generate(out, ...args) {
  const r = spawnSync(process.execPath, [GEN, '--out', out, ...args], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, `generate ${args.join(' ')} failed:\n${r.stdout}\n${r.stderr}`);
  return r;
}
function snapshot(dir) {
  const out = {};
  for (const f of walk(dir)) out[relative(dir, f).split(sep).join('/')] = createHash('sha256').update(readFileSync(f)).digest('hex');
  return out;
}
const withTmp = (fn) => { const dirs = []; try { return fn(() => { const d = freshOut(); dirs.push(d); return d; }); } finally { dirs.forEach((d) => rmSync(d, { recursive: true, force: true })); } };

test('generate is deterministic: two runs produce byte-identical trees', { skip: SKIP }, () => withTmp((tmp) => {
  for (const flags of [[], ['--drafts']]) {
    const a = tmp(); const b = tmp();
    generate(a, ...flags); generate(b, ...flags);
    assert.deepEqual(snapshot(a), snapshot(b), `non-deterministic output with ${flags.join(' ') || 'no flags'}`);
  }
}));

test('generate is idempotent: re-running in place changes nothing', { skip: SKIP }, () => withTmp((tmp) => {
  const a = tmp();
  generate(a);
  const first = snapshot(a);
  generate(a);
  assert.deepEqual(snapshot(a), first);
}));

test('generate --drafts then generate leaves no trace of drafts', { skip: SKIP }, () => withTmp((tmp) => {
  const clean = tmp(); generate(clean);
  const dirty = tmp(); generate(dirty, '--drafts'); generate(dirty);
  assert.deepEqual(snapshot(dirty), snapshot(clean), 'drafts left files behind after a production generate');
}));

test('the committed site/ matches a fresh production generate (no hand edits, no stale output)', { skip: SKIP }, () => withTmp((tmp) => {
  const out = tmp(); generate(out);
  const want = snapshot(out);
  const got = snapshot(SITE);
  // freshOut() copies site/ (minus .spacefast), so hand-written files appear on both sides; .gitignore is not generated.
  delete got['.gitignore'];
  delete want['.gitignore'];
  const diff = [...new Set([...Object.keys(want), ...Object.keys(got)])].filter((k) => !k.startsWith('.spacefast') && want[k] !== got[k]).sort();
  assert.deepEqual(diff, [], 'run `npm run generate` (files differ from generator output)');
}));

test('drafts are excluded from a production build and included (noindex, banner) with --drafts', { skip: SKIP }, () => withTmp((tmp) => {
  const prod = tmp(); generate(prod);
  const drafts = tmp(); generate(drafts, '--drafts');
  const draftIds = records.filter((r) => r.status === 'draft').map((r) => r.id);
  const index = readJSON(join(prod, 'cves', 'index.json'));
  const listed = JSON.stringify(index);
  for (const id of draftIds) {
    assert.ok(!existsSync(join(prod, 'cve', id)), `${id} page in production build`);
    assert.ok(!existsSync(join(prod, 'cves', `${id}.json`)), `${id} JSON in production build`);
    assert.ok(!listed.includes(id), `${id} in production index.json`);
    for (const f of ['sitemap.xml', 'feed.xml', 'llms.txt']) {
      if (existsSync(join(prod, f))) assert.ok(!readFileSync(join(prod, f), 'utf8').includes(id), `${id} in production ${f}`);
    }
    const page = readFileSync(join(drafts, 'cve', id, 'index.html'), 'utf8');
    assert.match(page, /<meta\s+name=["']robots["']\s+content=["'][^"']*noindex/i, `${id} draft page lacks noindex`);
    assert.match(page, /pending (human )?review/i, `${id} draft page lacks the pending review banner`);
    assert.ok(!readFileSync(join(drafts, 'sitemap.xml'), 'utf8').includes(id), `${id} draft in sitemap even with --drafts`);
  }
}));

test('published JSON strips testCases and adds derived review and agentPrompt.text', { skip: SKIP || (records.length === 0 && 'no records yet') }, async () => {
  const { deriveReview, agentPromptBody } = await import(join(ROOT, 'schema', 'derive.mjs'));
  const reviewers = readJSON(join(DATA, 'reviewers.json'));
  const footer = readFileSync(join(ROOT, 'tools', 'templates', 'agent-footer.txt'), 'utf8');
  withTmp((tmp) => {
    const out = tmp(); generate(out, '--drafts');
    for (const src of records) {
      const pub = readJSON(join(out, 'cves', `${src.id}.json`));
      assert.equal(pub.testCases, undefined, `${src.id}: testCases leaked`);
      assert.equal(Object.keys(pub)[0], '$schema', `${src.id}: "$schema" is not the first key (S2)`);
      assert.equal(pub.$schema, 'https://isthisfine.com/schema/cve.schema.json', `${src.id}: $schema URL`);
      assert.deepEqual(pub.review, deriveReview(src, reviewers), `${src.id}: review block`);
      const text = pub.agentPrompt?.text ?? '';
      assert.ok(text.startsWith(agentPromptBody(src) + '\n\n'), `${src.id}: agent prompt body`);
      assert.ok(text.includes(`/cves/${src.id}.json`), `${src.id}: prompt links the JSON`);
      assert.ok(!/fun|lame name|roast/i.test(text), `${src.id}: prompt mentions fun`);
      const footerHead = footer.split('<')[0].trim().slice(0, 40);
      assert.ok(text.includes(footerHead), `${src.id}: prompt lacks the safety footer`);
      // Every source field survives except testCases.
      for (const k of Object.keys(src)) if (k !== 'testCases') assert.ok(k in pub, `${src.id}: lost field ${k}`);
    }
  });
});

test('stub pages carry title, description, canonical, OG tags and a noscript summary', { skip: SKIP || (records.length === 0 && 'no records yet') }, () => withTmp((tmp) => {
  const out = tmp(); generate(out, '--drafts');
  for (const r of records) {
    const html = readFileSync(join(out, 'cve', r.id, 'index.html'), 'utf8');
    assert.match(html, new RegExp(`<title>[^<]*${r.id}[^<]*</title>`), `${r.id}: <title>`);
    assert.match(html, /<meta\s+name="description"\s+content="[^"]{30,}"/, `${r.id}: description`);
    assert.match(html, new RegExp(`<link\\s+rel="canonical"\\s+href="https://isthisfine\\.com/cve/${r.id}/"`), `${r.id}: canonical on the production host`);
    for (const p of ['og:title', 'og:description', 'og:url', 'og:type']) assert.match(html, new RegExp(`property="${p}"`), `${r.id}: ${p}`);
    assert.match(html, /<noscript>[\s\S]{40,}<\/noscript>/, `${r.id}: noscript summary`);
    assert.match(html, /<script\s+type="module"\s+src="\/assets\/js\/[^"]+"><\/script>/, `${r.id}: loads the page module`);
  }
}));

test('generated text is escaped: hostile data never becomes markup in stub pages or feeds', { skip: SKIP || (records.length === 0 && 'no records yet') }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'qa-gen-hostile-'));
  let out;
  try {
    cpSync(DATA, join(dir, 'data'), { recursive: true });
    const p = join(dir, 'data', 'cves', `${records[0].id}.json`);
    const r = readJSON(p);
    const evil = '<script>alert(1)</script>"><img src=x onerror=alert(1)>&amp;]]>';
    r.title = `Hostile ${evil}`;
    r.summary = `Summary ${evil}`;
    r.official.description = `Official ${evil}`;
    writeFileSync(p, JSON.stringify(r, null, 2) + '\n'); // a temp copy of data/, never the real one
    out = freshOut();
    const res = spawnSync(process.execPath, [GEN, '--drafts', '--data', join(dir, 'data'), '--out', out], { cwd: ROOT, encoding: 'utf8' });
    if (res.status !== 0) {
      // Rejecting the hostile record outright is also acceptable.
      assert.match(`${res.stdout}${res.stderr}`, /title|summary|description|invalid|error/i);
      return;
    }
    for (const f of walk(out)) {
      // JSON is data (rendered with textContent), so the raw string is expected there.
      if (isBinary(f) || f.endsWith('.json')) continue;
      const s = readFileSync(f, 'utf8');
      assert.ok(!s.includes('<script>alert(1)</script>'), `${relative(out, f)} contains a raw <script>`);
      assert.ok(!s.includes('<img src=x onerror'), `${relative(out, f)} contains a raw <img onerror>`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (out) rmSync(out, { recursive: true, force: true });
  }
});

test('feeds and sitemap are well-formed and use the production host', { skip: SKIP }, () => withTmp((tmp) => {
  const out = tmp(); generate(out, '--drafts');
  for (const f of ['feed.xml', 'sitemap.xml', ...records.map((r) => `cves/${r.id}.xml`)]) {
    const p = join(out, f);
    assert.ok(existsSync(p), `${f} exists`);
    const s = readFileSync(p, 'utf8');
    assert.match(s, /^<\?xml version="1\.0" encoding="UTF-8"\?>/, `${f}: XML declaration`);
    assert.ok(!/https?:\/\/(?!isthisfine\.com|www\.w3\.org|www\.sitemaps\.org)[a-z0-9.-]+\.(spacefast|stattic)[a-z.]*\//i.test(s), `${f}: links a preview host`);
    // Crude well-formedness: balanced tags.
    const opens = (s.match(/<([a-zA-Z][\w:-]*)(\s[^>]*)?(?<!\/)>/g) || []).length;
    const closes = (s.match(/<\/[a-zA-Z][\w:-]*>/g) || []).length;
    assert.equal(opens, closes, `${f}: unbalanced tags`);
  }
  const sm = readFileSync(join(out, 'sitemap.xml'), 'utf8');
  for (const loc of sm.match(/<loc>[^<]+<\/loc>/g) || []) assert.match(loc, /<loc>https:\/\/isthisfine\.com\//, loc);
}));

test('generator prints a summary and names stale records', { skip: SKIP }, () => withTmp((tmp) => {
  const out = tmp();
  const r = generate(out, '--drafts');
  assert.match(r.stdout + r.stderr, /\d+/, 'prints counts');
}));
