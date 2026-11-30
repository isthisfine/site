// Small zero-dependency filesystem helpers shared by the tools.
import { readdir, readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join, relative, sep, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SITE = join(ROOT, 'site');
export const DATA = join(ROOT, 'data');

/** Recursively list files under dir (absolute paths, sorted). Skips names in `skip`. */
export async function walk(dir, { skip = ['.spacefast', 'node_modules', '.git', '.DS_Store'] } = {}) {
  if (!existsSync(dir)) return [];
  const out = [];
  async function rec(d) {
    const entries = await readdir(d, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (skip.includes(e.name)) continue;
      const p = join(d, e.name);
      if (e.isDirectory()) await rec(p);
      else if (e.isFile()) out.push(p);
    }
  }
  await rec(dir);
  return out;
}

/** POSIX-style path relative to base. */
export function rel(base, p) {
  return relative(base, p).split(sep).join('/');
}

export async function readText(p) {
  return readFile(p, 'utf8');
}

export async function readJson(p) {
  return JSON.parse(await readFile(p, 'utf8'));
}

export async function isFile(p) {
  try {
    return (await stat(p)).isFile();
  } catch {
    return false;
  }
}

const TEXT_EXT = new Set([
  '.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.json', '.jsonc', '.xml', '.txt', '.md',
  '.svg', '.webmanifest', '.csv', '.yml', '.yaml', '',
]);

/** True for files we treat as text when scanning. Files without an extension (e.g. `_headers`) count as text. */
export function isTextFile(p) {
  const base = p.split('/').pop();
  const dot = base.lastIndexOf('.');
  const ext = dot <= 0 ? '' : base.slice(dot).toLowerCase();
  return TEXT_EXT.has(ext);
}
