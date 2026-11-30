// Shared helpers for the unit tests (owned by qa). Zero dependencies.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, extname, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SITE = join(ROOT, 'site');
export const DATA = join(ROOT, 'data');
export const TOOLS = join(ROOT, 'tools');
export const SCHEMA = join(ROOT, 'schema');

export const rel = (p) => relative(ROOT, p);

const SKIP_DIRS = new Set(['node_modules', '.git', '.spacefast', 'test-results', 'playwright-report', 'blob-report']);
const BINARY_EXT = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp', '.avif', '.ico', '.woff', '.woff2', '.ttf', '.otf', '.pdf', '.zip', '.gz']);

/** Recursively list files under dir (skips VCS, deps and Spacefast state). */
export function walk(dir, { exts = null } = {}) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    if (SKIP_DIRS.has(name)) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p, { exts }));
    else if (!exts || exts.includes(extname(p).toLowerCase())) out.push(p);
  }
  return out;
}

export const isBinary = (p) => BINARY_EXT.has(extname(p).toLowerCase());
export const read = (p) => readFileSync(p, 'utf8');
export const readJSON = (p) => JSON.parse(read(p));

/** First existing path among candidates (relative to ROOT), or null. */
export function firstExisting(...candidates) {
  for (const c of candidates) {
    const p = join(ROOT, c);
    if (existsSync(p)) return p;
  }
  return null;
}

/** Import a module if one of the candidate files exists; otherwise null (caller skips). */
export async function importIfExists(...candidates) {
  const p = firstExisting(...candidates);
  if (!p) return null;
  return { path: p, mod: await import(pathToFileURL(p).href) };
}

/** Pick the first export that exists on a module among several plausible names. */
export function pick(mod, ...names) {
  for (const n of names) if (typeof mod[n] === 'function') return mod[n];
  return null;
}

/** CVE source records (data/cves/*.json), parsed. */
export function cveRecords() {
  return walk(join(DATA, 'cves'), { exts: ['.json'] }).map((p) => ({ path: p, record: readJSON(p) }));
}

/** Strip HTML comments so scans don't trip on commented-out examples. */
export const stripHtmlComments = (s) => s.replace(/<!--[\s\S]*?-->/g, '');

/** Line number of a character index. */
export const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
