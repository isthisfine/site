// The published CVE record schema (PLAN.md §14, "Publish the CVE record schema for readers"; TASKS S1/S2).
// data owns the source, schema/cve.published.schema.json. generate copies it byte for byte to
// site/schema/cve.schema.json and puts "$schema" first in every /cves/<ID>.json, and check
// validates every generated record against it with the zero-dependency schema/jsonschema.mjs.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './fsutil.mjs';
import { SITE_ORIGIN } from './derive.mjs';
import { compileSchema } from '../../schema/jsonschema.mjs';

export const PUBLISHED_SCHEMA_SRC = join(ROOT, 'schema', 'cve.published.schema.json');
/** Path under site/ (and under the site root URL). */
export const PUBLISHED_SCHEMA_PATH = 'schema/cve.schema.json';
export const PUBLISHED_SCHEMA_URL = `${SITE_ORIGIN}/${PUBLISHED_SCHEMA_PATH}`;

/**
 * Read and compile the published schema. Returns null when the file doesn't exist yet (before S1),
 * so the build simply leaves the copy and the "$schema" key out. Throws on a malformed schema,
 * a keyword jsonschema.mjs doesn't implement, or a wrong $id.
 * @returns {{ text: string, schema: object, validate: (v: unknown) => { errors: { path: string, message: string }[] } } | null}
 */
export function loadPublishedSchema(path = PUBLISHED_SCHEMA_SRC) {
  if (!existsSync(path)) return null;
  const text = readFileSync(path, 'utf8');
  let schema;
  try {
    schema = JSON.parse(text);
  } catch (err) {
    throw new Error(`${path}: not valid JSON (${err.message})`);
  }
  if (schema?.$id !== PUBLISHED_SCHEMA_URL) {
    throw new Error(`${path}: $id must be ${PUBLISHED_SCHEMA_URL}, got ${JSON.stringify(schema?.$id)}`);
  }
  return { text, schema, validate: compileSchema(schema) };
}

/** The served record: "$schema" first, then the published record unchanged. */
export function withSchemaKey(pub) {
  return { $schema: PUBLISHED_SCHEMA_URL, ...pub };
}

/**
 * Check one served record against the published schema, plus the "$schema"-first rule.
 * Returns error strings prefixed with `file`.
 */
export function checkServedRecord(record, published, file) {
  const errors = [];
  if (!record || typeof record !== 'object' || Array.isArray(record)) return [`${file}: not a JSON object`];
  const first = Object.keys(record)[0];
  if (first !== '$schema' || record.$schema !== PUBLISHED_SCHEMA_URL) {
    errors.push(`${file}: the first key must be "$schema": "${PUBLISHED_SCHEMA_URL}" (got ${first === '$schema' ? JSON.stringify(record.$schema) : `first key ${JSON.stringify(first)}`})`);
  }
  for (const e of published.validate(record).errors) errors.push(`${file} ${e.path || '/'}: ${e.message} [published schema]`);
  return errors;
}
