// Paths, the local identity file (~/.config/isthisfine/identity.json), work files and data/ I/O.
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/** tools/itf, where config.json lives. */
export const ITF_DIR = resolve(dirname(realpathSync(fileURLToPath(import.meta.url))), '..');
export const CONFIG_DIR = process.env.ISTHISFINE_CONFIG_DIR || join(homedir(), '.config', 'isthisfine');
export const IDENTITY_FILE = join(CONFIG_DIR, 'identity.json');
/** Before the contribute/admin split the same file was called admin.json; it's still read. */
const LEGACY_IDENTITY_FILE = join(CONFIG_DIR, 'admin.json');

export function itfConfig() {
  return JSON.parse(readFileSync(join(ITF_DIR, 'config.json'), 'utf8'));
}

/** Who is running the helper: { reviewerId, repoPath }, or null before registration. */
export function readIdentity() {
  for (const f of [IDENTITY_FILE, LEGACY_IDENTITY_FILE]) if (existsSync(f)) return JSON.parse(readFileSync(f, 'utf8'));
  return null;
}

export function writeIdentity({ reviewerId, repoPath }) {
  mkdirSync(CONFIG_DIR, { recursive: true });
  writeFileSync(IDENTITY_FILE, `${JSON.stringify({ reviewerId, repoPath }, null, 2)}\n`, { mode: 0o600 });
}

/**
 * The workflow folder the helper was started from: "admin" when the current directory is inside
 * <repo>/admin, else "contribute". Work files live in <repo>/<workflow>/.work/ (gitignored), inside the
 * folder the user's agent was started in, so any agent can edit them without reaching outside it.
 */
export function workflowOf(root, cwd = process.cwd()) {
  const r = relative(root, resolve(cwd));
  return r === 'admin' || r.startsWith(`admin${sep}`) ? 'admin' : 'contribute';
}

export function workDir(root, cwd = process.cwd()) {
  return process.env.ISTHISFINE_WORK_DIR || join(root, workflowOf(root, cwd), '.work');
}

const isRepo = (p) => p && existsSync(join(p, 'PLAN.md')) && existsSync(join(p, 'schema', 'validate.mjs')) && existsSync(join(p, 'site'));

/**
 * The isthisfine repo to read and write: an explicit --root/--repo path, else the nearest repo at or
 * above the current directory. Never the clone this script lives in and never identity.json's repoPath,
 * so a run from a temp copy can only write inside that copy (PLAN.md §14).
 */
export function repoRoot(explicit, cwd = process.cwd()) {
  if (explicit) {
    if (!isRepo(explicit)) throw new Error(`--root ${explicit} is not an isthisfine repo (needs PLAN.md, schema/validate.mjs and site/).`);
    return resolve(explicit);
  }
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    if (isRepo(dir)) return dir;
    if (dirname(dir) === dir) break;
  }
  throw new Error(`No isthisfine repo at or above ${resolve(cwd)}. Run from your clone, or pass --root <path>.`);
}

export function paths(root) {
  return {
    root,
    data: join(root, 'data'),
    cves: join(root, 'data', 'cves'),
    reviewers: join(root, 'data', 'reviewers.json'),
    glossary: join(root, 'data', 'glossary.json'),
    site: join(root, 'site'),
    avatars: join(root, 'site', 'assets', 'reviewers'),
    cveFile: (id) => join(root, 'data', 'cves', `${id}.json`),
  };
}

export const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
export const writeJson = (p, v) => {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, `${JSON.stringify(v, null, 2)}\n`);
};

export function listRecords(root) {
  const dir = paths(root).cves;
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /^CVE-\d{4}-\d{4,}\.json$/.test(f))
    .sort()
    .map((f) => readJson(join(dir, f)));
}

export async function importRepo(root, rel) {
  return import(pathToFileURL(join(root, rel)).href);
}

/** Validate one record with data's validator (schema/README.md §9). Returns { errors: string[], warnings: string[] }. */
export async function validateRecord(root, record) {
  const { validateCve } = await importRepo(root, 'schema/validate.mjs');
  const p = paths(root);
  const glossary = existsSync(p.glossary) ? readJson(p.glossary) : [];
  const reviewers = existsSync(p.reviewers) ? readJson(p.reviewers) : [];
  const res = validateCve(record, { glossary, reviewers, fileName: `${record.id}.json`, file: `data/cves/${record.id}.json` });
  const fmt = (e) => (typeof e === 'string' ? e : `${e.path ?? ''} [${e.rule ?? ''}] ${e.message}`.trim());
  return { errors: res.errors.map(fmt), warnings: res.warnings.map(fmt) };
}
