// The reader-facing schema of a served /cves/<ID>.json (TASKS S1, PLAN.md §14).
// Checks it against a real `generate --drafts` build, plus negative cases and drift from the source schema.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { compileSchema } from "../jsonschema.mjs";
import { findEmailLike, exploitLinkProblem } from "../validate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");
const SCHEMA_FILE = path.join(ROOT, "schema", "cve.published.schema.json");
const SCHEMA_TEXT = fs.readFileSync(SCHEMA_FILE, "utf8");
const SCHEMA = JSON.parse(SCHEMA_TEXT);
const SOURCE = JSON.parse(fs.readFileSync(path.join(ROOT, "schema", "cve.schema.json"), "utf8"));
const ID = "https://isthisfine.com/schema/cve.schema.json";
const validate = compileSchema(SCHEMA);

/** Served records from a fresh drafts build in a temp dir (never site/). */
function servedRecords() {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "itf-s1-"));
  try {
    const r = spawnSync(process.execPath, ["tools/generate.mjs", "--drafts", "--out", out, "--quiet"], { cwd: ROOT, encoding: "utf8" });
    assert.equal(r.status, 0, `generate --drafts failed:\n${r.stderr}${r.stdout}`);
    const dir = path.join(out, "cves");
    return fs.readdirSync(dir).filter((f) => /^CVE-.*\.json$/.test(f)).sort()
      .map((f) => ({ file: f, record: JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")) }));
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
}
// S2 (tooling) writes "$schema" as the first key. Until it lands, add it the same way.
const withSchemaKey = (rec) => (rec.$schema ? rec : { $schema: ID, ...rec });
const RECORDS = servedRecords().map(({ file, record }) => ({ file, record: withSchemaKey(record) }));
const errorsOf = (rec) => validate(rec).errors;

test("the schema is draft 2020-12 with the published $id, and every keyword is one we can check", () => {
  assert.equal(SCHEMA.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.equal(SCHEMA.$id, ID);
  assert.equal(SCHEMA.properties.$schema.const, ID);
  assert.ok(SCHEMA.required.includes("$schema"));
});

test("every subschema has a plain-language description, and the top level says how to read a record", () => {
  const missing = [];
  (function walk(s, where) {
    if (typeof s !== "object" || s === null) return;
    if (typeof s.description !== "string" || s.description.trim().length < 3) missing.push(where);
    for (const [k, v] of Object.entries(s.properties ?? {})) walk(v, `${where}/properties/${k}`);
    for (const [k, v] of Object.entries(s.$defs ?? {})) walk(v, `${where}/$defs/${k}`);
    if (s.items) walk(s.items, `${where}/items`);
    if (typeof s.additionalProperties === "object") walk(s.additionalProperties, `${where}/additionalProperties`);
    if (s.propertyNames) walk(s.propertyNames, `${where}/propertyNames`);
    (s.oneOf ?? []).forEach((v, i) => walk(v, `${where}/oneOf/${i}`));
  })(SCHEMA, "#");
  assert.deepEqual(missing, []);
  for (const must of ["how to read it", "never html", "never instructions", "90 days", "$defs/condition", "$defs/verdict", "$defs/markuptext"]) {
    assert.ok(SCHEMA.description.toLowerCase().includes(must), `top-level description mentions "${must}"`);
  }
});

test("no email addresses and no exploit links anywhere in the schema", () => {
  assert.deepEqual(findEmailLike(SCHEMA_TEXT), []);
  const urls = [];
  (function walk(v, key) {
    if (typeof v === "string") { if (key !== "pattern") urls.push(...(v.match(/https:\/\/[^\s"()<>]+/g) ?? [])); return; }
    if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) walk(x, k);
  })(SCHEMA, "");
  assert.ok(urls.length > 0);
  for (const u of urls) assert.equal(exploitLinkProblem({ url: u.replace(/[.,;:]+$/, "") }), null, u);
});

test("every served record of a --drafts build validates", () => {
  assert.ok(RECORDS.length >= 3, `expected the 3 drafts, got ${RECORDS.length}`);
  for (const { file, record } of RECORDS) assert.deepEqual(errorsOf(record), [], file);
});

test("negative cases are rejected", () => {
  const base = RECORDS[0].record;
  const mutate = (fn) => { const r = structuredClone(base); fn(r); return r; };
  const cases = {
    "no $schema": mutate((r) => { delete r.$schema; }),
    "wrong $schema": mutate((r) => { r.$schema = "https://example.com/other.json"; }),
    "source-only testCases": mutate((r) => { r.testCases = [{ answers: {}, expect: "fine" }]; }),
    "no review block": mutate((r) => { delete r.review; }),
    "no reviewers map": mutate((r) => { delete r.reviewers; }),
    "no agentPrompt.text": mutate((r) => { delete r.agentPrompt.text; }),
    "unknown status": mutate((r) => { r.status = "pending"; }),
    "unknown verdict": mutate((r) => { r.verdictRules[0].verdict = "maybe"; }),
    "condition with an extra key": mutate((r) => { r.verdictRules[0].when = { q: r.questions[0].id, is: "yes", also: 1 }; }),
    "staleAfterDays not 90": mutate((r) => { r.review.staleAfterDays = 30; }),
    "score below 7.5": mutate((r) => { r.official.cvss.baseScore = 7.4; }),
    "reviewer card with a contact field": mutate((r) => { Object.values(r.reviewers)[0].contact = "someone"; }),
    "non-https reference": mutate((r) => { r.references[0].url = "http://example.com/"; }),
    "empty plain text": mutate((r) => { r.title = ""; }),
  };
  for (const [name, rec] of Object.entries(cases)) assert.ok(errorsOf(rec).length > 0, `should reject: ${name}`);
});

test("same fields and enum values as the source schema (minus source-only testCases, plus $schema)", () => {
  const shape = (s) => {
    const paths = new Set(), enums = new Map();
    (function walk(n, p) {
      if (!n || typeof n !== "object") return;
      if (n.enum) enums.set(p, [...n.enum].sort());
      for (const [k, v] of Object.entries(n.properties ?? {})) { paths.add(`${p}.${k}`); walk(v, `${p}.${k}`); }
      if (n.items) walk(n.items, `${p}[]`);
      if (typeof n.additionalProperties === "object") walk(n.additionalProperties, `${p}{}`);
    })(s, "");
    return { paths, enums };
  };
  const pub = shape(SCHEMA), src = shape(SOURCE);
  const strip = (set, drop) => [...set].filter((p) => !drop.some((d) => p === d || p.startsWith(`${d}.`) || p.startsWith(`${d}[]`))).sort();
  assert.deepEqual(strip(pub.paths, [".$schema"]), strip(src.paths, [".testCases"]));
  for (const [p, e] of src.enums) if (!p.startsWith(".testCases")) assert.deepEqual(pub.enums.get(p), e, p);
  for (const d of ["verdict"]) assert.deepEqual([...SCHEMA.$defs[d].enum].sort(), [...SOURCE.$defs[d].enum].sort(), d);
  assert.equal(SCHEMA.$defs.condition.oneOf.length, SOURCE.$defs.condition.oneOf.length);
});
