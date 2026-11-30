// tools/serve.mjs: routing and header emulation (Spacefast docs: /routing).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, headersFor, matchPattern, parseHeadersFile, parseSfJsoncHeaders, route } from '../serve.mjs';
import { previewUrls } from '../preview.mjs';

function fixtureSite() {
  const root = mkdtempSync(join(tmpdir(), 'itf-serve-'));
  mkdirSync(join(root, 'docs'), { recursive: true });
  mkdirSync(join(root, 'cves'), { recursive: true });
  mkdirSync(join(root, '.spacefast'), { recursive: true });
  writeFileSync(join(root, 'index.html'), '<h1>home</h1>');
  writeFileSync(join(root, 'docs', 'index.html'), '<h1>docs</h1>');
  writeFileSync(join(root, 'about.html'), '<h1>about</h1>');
  writeFileSync(join(root, '404.html'), '<h1>not here</h1>');
  writeFileSync(join(root, 'cves', 'index.json'), '{}');
  writeFileSync(join(root, '.spacefast', 'space.json'), '{}');
  writeFileSync(join(root, 'sf.jsonc'), '{ "superpowers": { "enabled": false } }');
  writeFileSync(
    join(root, '_headers'),
    "/*\n  X-Frame-Options: DENY\n  X-Test: a\n\n/cves/*\n  Access-Control-Allow-Origin: *\n  X-Test: b\n\n/docs/*\n  !X-Frame-Options\n",
  );
  return root;
}

test('pattern matching follows the Spacefast grammar', () => {
  assert.ok(matchPattern('/*', '/'));
  assert.ok(matchPattern('/*', '/a/b'));
  assert.ok(matchPattern('/cves/*', '/cves/CVE-1.json'));
  assert.ok(!matchPattern('/cves/*', '/cve/CVE-1/'));
  assert.ok(matchPattern('/glossary.json', '/glossary.json'));
  assert.ok(!matchPattern('/glossary.json', '/glossaryXjson'));
  assert.ok(matchPattern('/team/:name', '/team/sam'));
  assert.ok(!matchPattern('/team/:name', '/team/sam/x'));
});

test('headers accumulate, removals apply, repeats are comma-joined', () => {
  const fileBlocks = parseHeadersFile("/*\n  X-A: 1\n  X-B: keep\n\n/x/*\n  X-A: 2\n  !X-B\n");
  assert.deepEqual(headersFor('/y', { fileBlocks }), [['X-A', '1'], ['X-B', 'keep']]);
  assert.deepEqual(headersFor('/x/z', { fileBlocks }), [['X-A', '1, 2']]);
  const configBlocks = parseSfJsoncHeaders('{ // c\n "headers": [ { "source": "/*", "headers": [ { "key": "X-A", "value": "cfg" }, { "key": "X-C", "value": "3" } ] } ], }');
  assert.deepEqual(headersFor('/y', { fileBlocks, configBlocks }), [['X-A', '1'], ['X-C', '3'], ['X-B', 'keep']]);
});

test('routing: folders, clean URLs, private files, 404 walk', () => {
  const root = fixtureSite();
  try {
    assert.ok(route(root, '/').file.endsWith('index.html'));
    assert.equal(route(root, '/docs').redirect, '/docs/');
    assert.ok(route(root, '/docs/').file.endsWith(join('docs', 'index.html')));
    assert.equal(route(root, '/docs/index.html').redirect, '/docs/');
    assert.equal(route(root, '/docs/index').redirect, '/docs/');
    assert.ok(route(root, '/about').file.endsWith('about.html'));
    assert.equal(route(root, '/about.html').redirect, '/about');
    assert.equal(route(root, '/about/').redirect, '/about');
    // Config files are private; paths are case-sensitive like production (even on macOS disks).
    for (const p of ['/_headers', '/sf.jsonc', '/SF.JSONC', '/spacefast.json', '/spacefast.jsonc', '/sf.json', '/spacefast.config.ts', '/.sf/config.json', '/Docs/', '/ABOUT', '/CVES/index.json', '/.spacefast/space.json', '/../etc/passwd', '/%2e%2e/x', '/missing']) {
      const r = route(root, p);
      assert.ok(r.notFound, p);
    }
    assert.ok(route(root, '/docs/missing').file.endsWith('404.html'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('server sends real headers, 308s, 404s and 405s', async () => {
  const root = fixtureSite();
  const server = createServer({ root });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    let res = await fetch(`${base}/cves/index.json`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-test'), 'a, b');
    assert.match(res.headers.get('content-type'), /^application\/json/);
    res = await fetch(`${base}/`);
    assert.equal(res.headers.get('access-control-allow-origin'), null, 'CORS only where configured');
    res = await fetch(`${base}/docs/`);
    assert.equal(res.headers.get('x-frame-options'), null, '!Name removes');
    res = await fetch(`${base}/docs?x=1`, { redirect: 'manual' });
    assert.equal(res.status, 308);
    assert.equal(res.headers.get('location'), '/docs/?x=1');
    res = await fetch(`${base}/nope/deeper`);
    assert.equal(res.status, 404);
    assert.equal(await res.text(), '<h1>not here</h1>');
    res = await fetch(`${base}/_headers`);
    assert.equal(res.status, 404);
    res = await fetch(`${base}/`, { method: 'POST' });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get('allow'), 'GET, HEAD');
    res = await fetch(`${base}/`, { method: 'HEAD' });
    assert.equal(res.status, 200);
  } finally {
    server.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test('preview receipt URL extraction prefers preview, then immutable URLs', () => {
  const urls = previewUrls({ data: { space: { url: 'https://live.example' }, version: { immutableUrl: 'https://v1.example', previewUrl: 'https://p.example' }, other: 'https://ignored.example' } });
  assert.equal(urls[0].url, 'https://p.example');
  assert.equal(urls[1].url, 'https://v1.example');
  assert.ok(!urls.some((u) => u.url === 'https://ignored.example'));
});
