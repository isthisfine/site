#!/usr/bin/env node
// Build a servable copy of site/ outside the repo: copy site/ (without .spacefast/), then run
// `generate --out` into the copy, with drafts by default. site/ itself is never written.
// Used by playwright.config.mjs (e2e serves this copy) and by `serve.mjs --drafts`.
//
//   node tools/e2e-site.mjs [DIR] [--no-drafts]     DIR defaults to E2E_SITE_ROOT or E2E_SITE_DIR
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, SITE } from './lib/fsutil.mjs';

/** Fixed (not mkdtemp) so every Playwright worker re-evaluating the config agrees on it. */
export const E2E_SITE_DIR = join(tmpdir(), 'isthisfine-e2e');

/** Empty `dir`, copy site/ into it without .spacefast/, and generate into it. Returns `dir`. */
export function buildSiteCopy(dir, { drafts = true, quiet = true } = {}) {
  const out = resolve(dir);
  if (out === resolve(SITE) || resolve(SITE).startsWith(out + sep) || out === resolve(ROOT)) {
    throw new Error(`e2e-site: refusing to build into ${out} (it would overwrite the repo)`);
  }
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(SITE, out, { recursive: true, filter: (src) => !src.split(sep).includes('.spacefast') });
  const args = [join(ROOT, 'tools', 'generate.mjs'), ...(drafts ? ['--drafts'] : []), '--out', out, ...(quiet ? ['--quiet'] : [])];
  const r = spawnSync(process.execPath, args, { cwd: ROOT, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`e2e-site: generate failed (exit ${r.status})`);
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  const dir = args.find((a) => !a.startsWith('--')) ?? process.env.E2E_SITE_ROOT ?? E2E_SITE_DIR;
  try {
    const out = buildSiteCopy(dir, { drafts: !args.includes('--no-drafts') });
    console.log(`e2e-site: built ${out}${args.includes('--no-drafts') ? '' : ' (with drafts)'}`);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
