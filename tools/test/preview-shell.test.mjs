import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { publishArgs, safeMessage, DEFAULT_MESSAGE } from '../preview.mjs';
import { header, footer, shellBlocks } from '../templates/layout.mjs';
import { normalizeShell } from '../check.mjs';
import { SITE } from '../lib/fsutil.mjs';

test('preview publishes with no git author metadata and a plain message', () => {
  const args = publishArgs();
  assert.deepEqual(args.slice(0, 5), ['publish', 'site', '--target', 'preview', '--json']);
  assert.equal(args[args.indexOf('--source-type') + 1], 'direct-upload');
  assert.equal(args[args.indexOf('--message') + 1], DEFAULT_MESSAGE);
  for (const banned of ['--git', '--space', '--team', '-T', 'additive', 'production']) assert.ok(!args.includes(banned), banned);
  assert.ok(publishArgs({ dryRun: true }).includes('--dry-run'));
  assert.equal(safeMessage('T4 #2'), 'T4 #2');
  assert.throws(() => safeMessage('by someone@example.org'), /--message/);
  assert.throws(() => safeMessage('x'.repeat(81)), /--message/);
  for (const flag of ['--git', '-T', '-', '#x', ' --git']) assert.throws(() => publishArgs({ message: flag }), /--message/, flag);
});

test('generated header and footer come from site/index.html', () => {
  const canon = shellBlocks(readFileSync(join(SITE, 'index.html'), 'utf8'));
  assert.equal(String(footer()), canon.footer);
  assert.equal(String(header(null)), canon.header);
  const learn = String(header('learn'));
  assert.match(learn, /<a href="\/learn\/" aria-current="page">/);
  assert.match(String(header('cves-item')), /<a href="\/#cves" aria-current="true">/);
  assert.equal(normalizeShell(learn), normalizeShell(canon.header), 'aria-current is ignored by the shell gate');
  assert.notEqual(normalizeShell(canon.footer.replace('Reviewers', 'People')), normalizeShell(canon.footer));
  assert.equal(normalizeShell('<a>\n   <b>x</b>\n</a>'), normalizeShell('<a><b>x</b></a>'));
});
