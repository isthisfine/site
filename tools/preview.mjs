#!/usr/bin/env node
// `npm run preview` (PLAN.md §10.1). Only the lead runs this.
//   1. generate --drafts (drafts get a "Pending human review" banner and noindex)
//   2. sf publish site --target preview --json, then print the preview URL
//   3. generate (no drafts), always, so site/ is back to its production state
//
// This is the only place any tool runs the Spacefast CLI, and only with --target preview.
// Promote, rollback and production publishes are never scripted (PLAN.md §2.9, §10.3).
//
//   node tools/preview.mjs [--dry-run] [--no-drafts] [--message TEXT]
//     --dry-run     ask sf for the publish plan without uploading
//     --no-drafts   preview exactly the production state (no drafts). The admin skill uses this
//                   for the version it promotes, so drafts can never reach production.
//     --message     version-history note, e.g. a task id (letters, digits, space . _ : # - only)
//
// Privacy (PLAN.md §14): by default sf records git metadata on the version, including the commit
// author's name and email. `--source-type direct-upload` records none of it (checked with
// --dry-run --json: source.kind is "cli" and only the message remains), and `--message` replaces
// the commit message so nothing personal is sent.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, SITE } from './lib/fsutil.mjs';
const GENERATOR = join(ROOT, 'tools', 'generate.mjs');

/** Run the generator as its own process; exit status 0 or throw. */
export const DEFAULT_MESSAGE = 'Preview build';

/** A version-history note with no personal data: a short plain label such as a task id. */
export function safeMessage(text) {
  const s = String(text ?? '').trim();
  if (!s) return DEFAULT_MESSAGE;
  // Must start with a letter or digit, so the value can never be parsed as a flag (e.g. "--git").
  if (s.length > 80 || !/^[A-Za-z0-9][A-Za-z0-9 ._:#-]*$/.test(s)) throw new Error('preview: --message must start with a letter or digit and use only letters, digits, spaces and . _ : # - (at most 80 characters)');
  return s;
}

/** The exact sf arguments (PLAN.md §14 allowlist: preview target, no --git/--space/additive). */
export function publishArgs({ dryRun = false, message = DEFAULT_MESSAGE } = {}) {
  return ['publish', 'site', '--target', 'preview', '--json', '--source-type', 'direct-upload', '--message', safeMessage(message), ...(dryRun ? ['--dry-run'] : [])];
}

function generate(args) {
  const r = spawnSync(process.execPath, [GENERATOR, ...args], { cwd: ROOT, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`generate ${args.join(' ')} failed (exit ${r.status})`);
}

/** Pull the most useful URL out of the publish receipt. Field names aren't documented, so look broadly. */
export function previewUrls(receipt) {
  const found = [];
  const visit = (v, path) => {
    if (typeof v === 'string' && /^https:\/\//.test(v) && /url|host|link/i.test(path)) found.push({ path, url: v });
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) visit(x, path ? `${path}.${k}` : k);
  };
  visit(receipt, '');
  const rank = (p) => (/preview/i.test(p) ? 0 : /immutable/i.test(p) ? 1 : /version/i.test(p) ? 2 : 3);
  return found.sort((a, b) => rank(a.path) - rank(b.path));
}

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  const withDrafts = !process.argv.includes('--no-drafts');
  const mi = process.argv.indexOf('--message');
  const message = safeMessage(mi > 0 ? process.argv[mi + 1] : DEFAULT_MESSAGE);
  if (!existsSync(join(SITE, '.spacefast', 'space.json'))) {
    console.error('preview: site/.spacefast/space.json is missing, so site/ is not linked to the Spacefast space.');
    process.exit(1);
  }
  const version = spawnSync('sf', ['--version'], { encoding: 'utf8' });
  if (version.status !== 0) {
    console.error('preview: the Spacefast CLI (sf) is not installed or not on PATH. See https://spacefast.com/docs/cli');
    process.exit(1);
  }

  let status = 1;
  try {
    console.log(`preview: step 1/3, generating ${withDrafts ? 'with drafts' : 'the production state (no drafts)'}`);
    generate(withDrafts ? ['--drafts'] : []);

    console.log(`preview: step 2/3, ${dryRun ? 'dry run of ' : ''}sf publish site --target preview`);
    const r = spawnSync('sf', publishArgs({ dryRun, message }), { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (r.stderr) process.stderr.write(r.stderr);
    let receipt = null;
    try {
      receipt = JSON.parse(r.stdout);
    } catch {
      if (r.stdout) process.stdout.write(r.stdout);
    }
    if (r.status !== 0) {
      console.error(`preview: sf publish failed (exit ${r.status}).`);
      if (receipt) console.error(JSON.stringify(receipt.error ?? receipt, null, 2));
    } else if (dryRun) {
      console.log(`preview: dry run ok, ${receipt?.data?.files?.count ?? '?'} file(s) would be published`);
      status = 0;
    } else {
      const urls = previewUrls(receipt);
      if (urls.length) {
        console.log(`\nPreview URL: ${urls[0].url}`);
        for (const u of urls.slice(1)) console.log(`  also: ${u.path} = ${u.url}`);
      } else {
        console.log('preview: published, but no URL found in the receipt:');
        console.log(JSON.stringify(receipt, null, 2));
      }
      console.log('Preview hosts are always noindex. Edge cache may hold pages for up to 10 minutes.');
      if (withDrafts) console.log('This preview includes drafts: never promote it after launch (pre-launch exception, PLAN §14). For a version to promote, run npm run preview -- --no-drafts.');
      status = 0;
    }
  } finally {
    console.log('preview: step 3/3, regenerating without drafts so site/ matches production');
    generate(['--quiet']);
  }
  process.exit(status);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) await main();
