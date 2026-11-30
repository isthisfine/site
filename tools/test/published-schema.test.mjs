// S2 (PLAN.md §14): the published record schema is copied into site/, every /cves/<ID>.json starts
// with "$schema", and check validates the served records. Uses a stand-in schema in a temp dir, so
// these tests don't depend on data's schema/cve.published.schema.json.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, generate, isGeneratedPath } from '../generate.mjs';
import { gateSchema, ownerOf } from '../check.mjs';
import { PUBLISHED_SCHEMA_PATH, PUBLISHED_SCHEMA_URL, checkServedRecord, loadPublishedSchema } from '../lib/published-schema.mjs';

const FIXTURES = fileURLToPath(new URL('./fixtures/data', import.meta.url));

function standIn(dir, extra = {}) {
  const schema = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: PUBLISHED_SCHEMA_URL,
    title: 'Stand-in published record schema (test only)',
    type: 'object',
    required: ['$schema', 'id', 'status', 'reviewers', 'review'],
    properties: {
      $schema: { const: PUBLISHED_SCHEMA_URL, description: 'Pointer to this schema.' },
      id: { type: 'string', pattern: '^CVE-\\d{4}-\\d{4,}$' },
      status: { enum: ['draft', 'published', 'retracted'] },
      ...extra,
    },
  };
  const p = join(dir, 'cve.published.schema.json');
  writeFileSync(p, `${JSON.stringify(schema, null, 2)}\n`);
  return p;
}

test('URL and path: the schema is served from the site root, and the path is generated and tooling-owned', () => {
  assert.equal(PUBLISHED_SCHEMA_URL, 'https://isthisfine.com/schema/cve.schema.json');
  assert.equal(PUBLISHED_SCHEMA_PATH, 'schema/cve.schema.json');
  assert.ok(isGeneratedPath('schema/cve.schema.json'));
  assert.ok(!isGeneratedPath('schema/other.json'));
  assert.match(ownerOf('site/schema/cve.schema.json'), /^tooling/);
  assert.equal(ownerOf('schema/cve.published.schema.json'), 'data');
});

test('build copies the schema verbatim and puts "$schema" first in every record', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'itf-pubschema-'));
  try {
    const src = standIn(tmp);
    for (const drafts of [false, true]) {
      const { files, included, publishedErrors } = await build({ dataDir: FIXTURES, drafts, publishedSchema: src });
      assert.deepEqual(publishedErrors, []);
      assert.equal(files.get(PUBLISHED_SCHEMA_PATH), readFileSync(src, 'utf8'));
      for (const r of included) {
        const text = files.get(`cves/${r.id}.json`);
        assert.ok(text.startsWith(`{\n  "$schema": "${PUBLISHED_SCHEMA_URL}",\n  "schemaVersion"`), `${r.id} starts with $schema`);
      }
      // The index, glossary and sitemap are untouched: no $schema, and the schema is not a page.
      assert.ok(!files.get('cves/index.json').includes('$schema'));
      assert.ok(!files.get('glossary.json').includes('$schema'));
      assert.ok(!files.get('sitemap.xml').includes('/schema/'));
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('without the published schema (before S1), records go out unchanged and nothing is copied', async () => {
  const { files } = await build({ dataDir: FIXTURES, publishedSchema: join(tmpdir(), 'itf-no-such-schema.json') });
  assert.ok(!files.has(PUBLISHED_SCHEMA_PATH));
  for (const [p, text] of files) if (/^cves\/CVE-.*\.json$/.test(p)) assert.ok(!text.includes('"$schema"'), p);
});

test('a record that breaks the published schema fails the build; a wrong $id is refused', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'itf-pubschema-'));
  try {
    const strict = standIn(tmp, { id: { type: 'string', pattern: '^NOPE$' } });
    const { publishedErrors } = await build({ dataDir: FIXTURES, publishedSchema: strict });
    assert.ok(publishedErrors.some((e) => /site\/cves\/CVE-.*\.json \/id: must match \^NOPE\$/.test(e)), publishedErrors.join('\n'));
    await assert.rejects(generate({ dataDir: FIXTURES, outDir: join(tmp, 'out'), quiet: true, publishedSchema: strict }), /published-mode validation/);

    const bad = join(tmp, 'bad-id.json');
    writeFileSync(bad, JSON.stringify({ $id: 'https://example.org/x.json', type: 'object' }));
    assert.throws(() => loadPublishedSchema(bad), /\$id must be https:\/\/isthisfine\.com\/schema\/cve\.schema\.json/);
    writeFileSync(bad, JSON.stringify({ $id: PUBLISHED_SCHEMA_URL, type: 'object', anyOf: [] }));
    assert.throws(() => loadPublishedSchema(bad), /unsupported keyword "anyOf"/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('checkServedRecord wants "$schema" as the first key', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'itf-pubschema-'));
  try {
    const ps = loadPublishedSchema(standIn(tmp));
    const ok = { $schema: PUBLISHED_SCHEMA_URL, id: 'CVE-2099-0001', status: 'published', reviewers: {}, review: {} };
    assert.deepEqual(checkServedRecord(ok, ps, 'x.json'), []);
    const { $schema, ...rest } = ok;
    assert.match(checkServedRecord({ ...rest, $schema }, ps, 'x.json')[0], /first key must be "\$schema"/);
    assert.ok(checkServedRecord(rest, ps, 'x.json').some((e) => /first key/.test(e)));
    assert.ok(checkServedRecord({ ...ok, $schema: 'https://example.org/s.json' }, ps, 'x.json').length >= 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('gateSchema: passes on a generated site, catches a stale schema copy and a record without "$schema"', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'itf-pubschema-'));
  try {
    const src = standIn(tmp);
    const site = join(tmp, 'site');
    mkdirSync(site);
    await generate({ dataDir: FIXTURES, outDir: site, quiet: true, publishedSchema: src });
    assert.ok(existsSync(join(site, PUBLISHED_SCHEMA_PATH)));
    // The drafts half of the gate builds from the real data/; a stand-in schema accepts it too.
    const good = await gateSchema({ siteDir: site, publishedSchema: src });
    assert.deepEqual(good.errors, []);
    assert.match(good.notes[0], /record\(s\) in site\//);

    const recFile = join(site, 'cves', 'CVE-2099-0003.json');
    const rec = JSON.parse(readFileSync(recFile, 'utf8'));
    delete rec.$schema;
    writeFileSync(recFile, JSON.stringify(rec));
    writeFileSync(join(site, PUBLISHED_SCHEMA_PATH), readFileSync(src, 'utf8').replace('test only', 'edited'));
    const bad = await gateSchema({ siteDir: site, publishedSchema: src });
    assert.ok(bad.errors.some((e) => /site\/schema\/cve\.schema\.json differs/.test(e)), bad.errors.join('\n'));
    assert.ok(bad.errors.some((e) => /site\/cves\/CVE-2099-0003\.json: the first key must be "\$schema"/.test(e)), bad.errors.join('\n'));

    assert.ok((await gateSchema({ siteDir: site, publishedSchema: join(tmp, 'missing.json') })).skip);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
