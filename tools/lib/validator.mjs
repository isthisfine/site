// Adapter around data's schema/validate.mjs, so tools don't depend on its exact export name.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT, DATA, SITE } from './fsutil.mjs';

export const VALIDATOR = join(ROOT, 'schema', 'validate.mjs');

export async function loadValidator() {
  if (!existsSync(VALIDATOR)) return null;
  return import(pathToFileURL(VALIDATOR).href);
}

/** Validate all of data/. Returns { available, errors: string[], warnings: string[] }. */
export async function validateRepo({ root = ROOT, dataDir = DATA, siteDir = SITE } = {}) {
  const mod = await loadValidator();
  if (!mod) return { available: false, errors: [], warnings: [] };
  const fn = mod.validateAll ?? mod.validateRepo ?? mod.default;
  if (typeof fn !== 'function') {
    return { available: true, errors: ['schema/validate.mjs has no validateAll export (schema/README.md §9)'], warnings: [] };
  }
  const res = await fn({ root, dataDir, siteDir });
  const list = (v) =>
    (v ?? []).map((e) =>
      typeof e === 'string' ? e : e?.message ? [e.file, e.path, e.rule && `[${e.rule}]`, e.message].filter(Boolean).join(' ') : JSON.stringify(e),
    );
  if (Array.isArray(res)) return { available: true, errors: list(res), warnings: [] };
  return { available: true, errors: list(res?.errors), warnings: list(res?.warnings) };
}
