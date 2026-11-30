#!/usr/bin/env node
// Generator (PLAN.md §7). Zero dependencies.
//
//   node tools/generate.mjs              production: published + retracted records into site/
//   node tools/generate.mjs --drafts     also drafts (preview only; npm run preview uses this)
//   node tools/generate.mjs --out DIR    write the generated files into DIR instead (used by check)
//   --quiet                              print errors only
//
// Validates data/ first and stops on any error. Output is deterministic: stable ordering
// and no timestamps except those in data/. Generated files no longer produced are deleted.

import { existsSync } from 'node:fs';
import { mkdir, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ROOT, SITE, DATA, walk, rel, readJson, readText } from './lib/fsutil.mjs';
import { loadValidator, validateRepo } from './lib/validator.mjs';
import { byUpdated, deriveReview, indexEntry, isStale, daysSinceReview, publishedRecord, pageUrl, SITE_ORIGIN } from './lib/derive.mjs';
import { cvePage } from './templates/cve-page.mjs';
import { reviewersPage } from './templates/reviewers.mjs';
import { hallOfHypePage } from './templates/hall-of-hype.mjs';
import { cveFeed, siteFeed } from './templates/feeds.mjs';
import { sitemap } from './templates/sitemap.mjs';
import { PUBLISHED_SCHEMA_PATH, PUBLISHED_SCHEMA_SRC, checkServedRecord, loadPublishedSchema, withSchemaKey } from './lib/published-schema.mjs';

/** Paths (relative to site/) that the generator owns. Anything else in site/ is hand-written. */
export function isGeneratedPath(p) {
  return (
    /^cve\/CVE-\d{4}-\d{4,}\/index\.html$/.test(p) ||
    /^cves\/(index\.json|CVE-\d{4}-\d{4,}\.(json|xml))$/.test(p) ||
    p === PUBLISHED_SCHEMA_PATH ||
    ['glossary.json', 'feed.xml', 'sitemap.xml', 'reviewers/index.html', 'hall-of-hype/index.html'].includes(p)
  );
}

const json = (v) => `${JSON.stringify(v, null, 2)}\n`;

async function loadLabels() {
  const p = join(SITE, 'assets', 'js', 'labels.js');
  if (!existsSync(p)) return null;
  try {
    return await import(pathToFileURL(p).href);
  } catch {
    return null;
  }
}

export async function loadData(dataDir = DATA) {
  const cveDir = join(dataDir, 'cves');
  const files = existsSync(cveDir) ? (await readdir(cveDir)).filter((f) => f.endsWith('.json')).sort() : [];
  const records = [];
  for (const f of files) records.push(await readJson(join(cveDir, f)));
  const glossary = existsSync(join(dataDir, 'glossary.json')) ? await readJson(join(dataDir, 'glossary.json')) : [];
  const reviewers = existsSync(join(dataDir, 'reviewers.json')) ? await readJson(join(dataDir, 'reviewers.json')) : [];
  return { records, glossary, reviewers };
}

/** Hand-written HTML pages in site/ for the sitemap, as root-relative clean URLs. noindex pages and 404s are skipped. */
async function handWrittenPages(siteDir) {
  const out = [];
  for (const f of await walk(siteDir)) {
    const r = rel(siteDir, f);
    if (!r.endsWith('.html') || isGeneratedPath(r) || /(^|\/)404\.html$/.test(r)) continue;
    const text = await readText(f);
    if (/<meta\s+name=["']robots["'][^>]*noindex/i.test(text)) continue;
    const path = r === 'index.html' ? '/' : r.endsWith('/index.html') ? `/${r.slice(0, -'index.html'.length)}` : `/${r.slice(0, -'.html'.length)}`;
    out.push({ path });
  }
  return out;
}

/** Build every generated file in memory: Map(relativePath → string). */
export async function build({ drafts = false, dataDir = DATA, siteDir = SITE, publishedSchema = PUBLISHED_SCHEMA_SRC } = {}) {
  const { records, glossary, reviewers } = await loadData(dataDir);
  const labels = await loadLabels();
  const glossaryById = new Map(glossary.map((t) => [t.id, t]));
  const reviewersById = new Map(reviewers.map((r) => [r.id, r]));

  const included = records.filter((r) => r.status === 'published' || r.status === 'retracted' || (drafts && r.status === 'draft')).sort(byUpdated(reviewers));
  const listed = included.filter((r) => r.status !== 'retracted');

  const files = new Map();
  const { validateCve } = (await loadValidator()) ?? {};
  const publishedErrors = [];
  // The reader-facing schema (PLAN §14, S2): copied verbatim and linked from every record's "$schema".
  // Absent until data writes it (S1); then records go out without the key.
  const served = loadPublishedSchema(publishedSchema);
  if (served) files.set(PUBLISHED_SCHEMA_PATH, served.text);
  for (const rec of included) {
    const pub = publishedRecord(rec, reviewers);
    // Check the output too: published shape, derived blocks, agent prompt budget (schema/README.md §8.8).
    // The internal schema describes the record without "$schema"; the published schema checks the served form.
    if (validateCve) {
      const res = validateCve(pub, { glossary, reviewers, mode: 'published', file: `site/cves/${rec.id}.json` });
      for (const e of res.errors) publishedErrors.push(`${e.file ?? rec.id} ${e.path ?? ''} [${e.rule ?? ''}] ${e.message ?? e}`);
    }
    const out = served ? withSchemaKey(pub) : pub;
    if (served) publishedErrors.push(...checkServedRecord(out, served, `site/cves/${rec.id}.json`));
    files.set(`cves/${rec.id}.json`, json(out));
    files.set(`cves/${rec.id}.xml`, cveFeed(rec, reviewersById));
    files.set(`cve/${rec.id}/index.html`, cvePage(rec, { glossary: glossaryById, labels }));
  }
  files.set(
    'cves/index.json',
    json({ schemaVersion: 1, site: SITE_ORIGIN, count: listed.length, cves: listed.map((r) => indexEntry(r, reviewers)) }),
  );
  files.set('glossary.json', json(glossary));
  // The site feed leaves drafts out, like the sitemap (lead, PLAN §14): readers would otherwise keep
  // pre-launch draft entries forever. Per-CVE feeds for drafts stay, flagged, linked only from the draft page.
  files.set('feed.xml', siteFeed(included.filter((r) => r.status !== 'draft'), reviewersById));
  files.set('reviewers/index.html', reviewersPage(reviewers, included));
  files.set('hall-of-hype/index.html', hallOfHypePage(listed, { labels }));

  const pages = [
    ...(await handWrittenPages(siteDir)),
    { path: '/reviewers/' },
    { path: '/hall-of-hype/' },
    ...included.filter((r) => r.status !== 'draft').map((r) => ({ path: pageUrl(r.id), lastmod: deriveReview(r, reviewers).lastUpdatedAt.slice(0, 10) })),
  ];
  files.set('sitemap.xml', sitemap(pages));

  return { files, records, reviewers, included, listed, publishedErrors };
}

async function removeEmptyDirs(dir, stopAt) {
  let d = dir;
  while (d.startsWith(stopAt) && d !== stopAt) {
    try {
      await rmdir(d);
    } catch {
      return;
    }
    d = dirname(d);
  }
}

/** Write the build to outDir (site/ by default) and delete generated files that are no longer produced. */
export async function generate({ drafts = false, outDir = SITE, quiet = false, now = new Date(), dataDir = DATA, publishedSchema = PUBLISHED_SCHEMA_SRC } = {}) {
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const v = await validateRepo({ dataDir });
  if (!v.available) throw new Error('schema/validate.mjs is missing; the generator validates data/ before writing anything.');
  for (const w of v.warnings) log(`warning: ${w}`);
  if (v.errors.length) {
    const err = new Error(`data/ failed validation (${v.errors.length} error(s)):\n  ${v.errors.join('\n  ')}`);
    err.validation = v.errors;
    throw err;
  }

  const { files, records, reviewers, included, listed, publishedErrors } = await build({ drafts, dataDir, publishedSchema });
  if (publishedErrors.length) {
    const err = new Error(`generated JSON failed published-mode validation (${publishedErrors.length} error(s)):\n  ${publishedErrors.join('\n  ')}`);
    err.validation = publishedErrors;
    throw err;
  }
  const written = [];
  const unchanged = [];
  const removed = [];
  for (const [p, content] of files) {
    const target = join(outDir, p);
    if (existsSync(target) && (await readFile(target, 'utf8')) === content) {
      unchanged.push(p);
      continue;
    }
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, content);
    written.push(p);
  }
  // Delete generated files that are no longer produced (a draft left over from a preview, a
  // removed record). Only paths matching isGeneratedPath() are ever touched.
  for (const f of await walk(outDir)) {
    const p = rel(outDir, f);
    if (isGeneratedPath(p) && !files.has(p)) {
      await rm(f);
      removed.push(p);
      await removeEmptyDirs(dirname(f), resolve(outDir));
    }
  }

  const counts = { draft: 0, published: 0, retracted: 0 };
  for (const r of records) counts[r.status] = (counts[r.status] ?? 0) + 1;
  log(`generate${drafts ? ' --drafts' : ''}: ${records.length} record(s) in data/ (${counts.published} published, ${counts.retracted} retracted, ${counts.draft} draft)`);
  log(`  included: ${included.length} page(s), ${listed.length} in /cves/index.json${drafts ? ' (drafts included: preview only, never commit this state)' : ''}`);
  const reviews = included.map((r) => [r, deriveReview(r, reviewers)]);
  const stale = reviews.filter(([, rv]) => rv.lastReviewedAt && isStale(rv, now));
  const neverReviewed = reviews.filter(([, rv]) => !rv.lastReviewedAt).map(([r]) => r);
  for (const [r, rv] of stale) log(`  STALE: ${r.id} last reviewed ${daysSinceReview(rv, now)} days ago (limit ${rv.staleAfterDays})`);
  if (neverReviewed.length) log(`  not yet reviewed by a human (shown as stale): ${neverReviewed.map((r) => r.id).join(', ')}`);
  if (!stale.length && !neverReviewed.length) log('  stale: none');
  log(`  files: ${written.length} written, ${unchanged.length} unchanged, ${removed.length} removed`);
  for (const p of written) log(`    + ${p}`);
  for (const p of removed) log(`    - ${p}`);
  return { files, written, unchanged, removed, stale, included, listed };
}

async function main() {
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    if (i < 0) return null;
    if (!args[i + 1] || args[i + 1].startsWith('--')) {
      console.error('usage: generate.mjs [--drafts] [--out DIR] [--data DIR] [--quiet]');
      process.exit(2);
    }
    return resolve(args[i + 1]);
  };
  const outDir = opt('--out') ?? SITE;
  const dataDir = opt('--data') ?? DATA;
  if (dataDir !== DATA && outDir === SITE) {
    console.error('generate: --data needs --out, so test data never lands in site/');
    process.exit(2);
  }
  try {
    await generate({ drafts: args.includes('--drafts'), outDir, dataDir, quiet: args.includes('--quiet') });
  } catch (err) {
    console.error(`generate failed: ${err.validation ? err.message : err.stack || err}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) await main();
