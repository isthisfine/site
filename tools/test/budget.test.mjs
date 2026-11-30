import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BUDGET_BYTES, gateBudget } from '../check.mjs';

const KB = 1024;

function site(files) {
  const dir = mkdtempSync(join(tmpdir(), 'itf-budget-'));
  for (const [path, kb] of Object.entries(files)) {
    mkdirSync(join(dir, path, '..'), { recursive: true });
    writeFileSync(join(dir, path), 'x'.repeat(kb * KB));
  }
  return dir;
}

test('budget is 300 KB of JS + CSS (PLAN.md §5.11, raised by the owner)', () => {
  assert.equal(BUDGET_BYTES, 300 * KB);
});

test('design demo files count like any others', async () => {
  const files = { 'assets/css/site.css': 100, 'assets/css/design.css': 150, 'design/demo.css': 10, 'assets/icons.svg': 500, 'index.html': 500 };
  const under = site({ ...files, 'assets/js/design.js': 30 });
  const over = site({ ...files, 'assets/js/design.js': 50 });
  try {
    const ok = await gateBudget({ siteDir: under });
    assert.deepEqual(ok.errors, []);
    assert.deepEqual(ok.notes, ['4 file(s), 290.0 KB of 300.0 KB'], 'design.css, design.js and design/** are counted; SVG and HTML are not');
    const bad = await gateBudget({ siteDir: over });
    assert.equal(bad.errors.length, 1);
    assert.match(bad.errors[0], /310\.0 KB, over the 300\.0 KB budget\. Largest: assets\/css\/design\.css 150\.0 KB/);
    assert.match(bad.errors[0], /assets\/js\/design\.js 50\.0 KB/);
  } finally {
    rmSync(under, { recursive: true, force: true });
    rmSync(over, { recursive: true, force: true });
  }
});
