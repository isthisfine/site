#!/usr/bin/env node
// `npm run check`: the fast quality gates from PLAN.md §9. Zero dependencies.
//
// Each gate returns { skip } when the thing it checks doesn't exist yet, or
// { errors, notes }. Any error fails the run (exit 1). Gates that skip are
// listed so nobody mistakes "not built yet" for "passing".
//
//   node tools/check.mjs            run every gate
//   node tools/check.mjs csp email  run only gates whose key matches

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, extname } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { ROOT, SITE, DATA, walk, rel, readText, readJson, isFile, isTextFile } from './lib/fsutil.mjs';
import { validateRepo } from './lib/validator.mjs';
import { shellBlocks } from './templates/layout.mjs';

export const BUDGET_BYTES = 300 * 1024; // PLAN.md §5.11: JS + CSS under 300 KB uncompressed (raised by the owner, §14)
export const SITE_HOSTS = ['isthisfine.com', 'www.isthisfine.com'];

// PLAN.md §2.4. The meta fallback carries every directive except frame-ancestors.
export const CSP_DIRECTIVES = {
  'default-src': ["'none'"],
  'script-src': ["'self'"],
  'style-src': ["'self'"],
  'img-src': ["'self'", 'data:'],
  'connect-src': ["'self'"],
  'font-src': ["'self'"],
  'manifest-src': ["'self'"],
  'base-uri': ["'none'"],
  'form-action': ["'none'"],
};

// PLAN.md §4.8: the exact email pattern. Binaries use a stricter ASCII form,
// because random bytes match the loose one.
const EMAIL_RE = /[^\s@]+@[^\s@]+\.[^\s@]+/;
const EMAIL_RE_BINARY = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;

const DANGEROUS_DOM = [
  [/\binnerHTML\b/, 'innerHTML'],
  [/\bouterHTML\b/, 'outerHTML'],
  [/\binsertAdjacentHTML\b/, 'insertAdjacentHTML'],
  [/\bdocument\s*\.\s*write(ln)?\b/, 'document.write'],
  [/(^|[^.\w$])eval\s*\(/, 'eval('],
  [/\bnew\s+Function\s*\(/, 'new Function('],
  [/\bcreateContextualFragment\b/, 'createContextualFragment'],
  [/\bsetHTML(Unsafe)?\b/, 'setHTML'],
  [/\bsrcdoc\b/, 'srcdoc'],
  [/\bDOMParser\b/, 'DOMParser'],
  [/\bset(Timeout|Interval)\s*\(\s*['"`]/, 'setTimeout/setInterval with a string'],
];

// ---------------------------------------------------------------- helpers

async function siteFiles(exts, dir = SITE) {
  const files = await walk(dir);
  return exts ? files.filter((f) => exts.includes(extname(f).toLowerCase())) : files;
}

function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** Remove block comments and whole-line // comments, keeping line numbers. */
export function stripJsComments(src) {
  const noBlocks = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
  return noBlocks
    .split('\n')
    .map((l) => (/^\s*\/\//.test(l) ? '' : l))
    .join('\n');
}

/** Remove HTML comments, keeping line numbers. */
function stripHtmlComments(src) {
  return src.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));
}

/** Iterate start tags: yields { name, attrs (raw string), index }. */
export function* startTags(html) {
  const re = /<([a-zA-Z][a-zA-Z0-9-]*)(\s(?:[^>"']|"[^"]*"|'[^']*')*)?\/?>/g;
  let m;
  while ((m = re.exec(html))) yield { name: m[1].toLowerCase(), attrs: m[2] || '', index: m.index };
}

/** Parse a raw attribute string into a Map (lowercased names). */
export function parseAttrs(raw) {
  const map = new Map();
  const re = /([^\s"'=<>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(raw))) map.set(m[1].toLowerCase(), m[2] ?? m[3] ?? m[4] ?? '');
  return map;
}

function decodeEntities(s) {
  return s
    .replace(/&#x([0-9a-f]+);?/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);?/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&colon;/gi, ':')
    .replace(/&tab;/gi, '\t')
    .replace(/&newline;/gi, '\n')
    .replace(/&amp;/g, '&');
}

function isJavascriptUrl(v) {
  return /^\s*javascript:/i.test(decodeEntities(v).replace(/[\u0000- ]/g, ''));
}

function siteUrlToPath(value) {
  try {
    const u = new URL(value);
    if (!/^https?:$/.test(u.protocol) || !SITE_HOSTS.includes(u.hostname)) return null;
    return u.pathname;
  } catch {
    return null;
  }
}

/** Does a site URL path resolve to a file in site/ (cleanUrls + index.html)? */
export async function resolveSitePath(pathname, siteDir = SITE) {
  let p;
  try {
    p = decodeURIComponent(pathname);
  } catch {
    return false;
  }
  if (p.includes('..')) return false;
  const base = join(siteDir, p);
  const candidates = p.endsWith('/') ? [join(base, 'index.html')] : [base, `${base}.html`, join(base, 'index.html')];
  for (const c of candidates) if (await isFile(c)) return true;
  return false;
}

function run(cmd, args, opts = {}) {
  return spawnSync(cmd, args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
}

function tail(s, n = 40) {
  return String(s || '').trimEnd().split('\n').slice(-n).join('\n');
}

// ---------------------------------------------------------------- gates

/** Schema validation + cross-record checks (PLAN.md §4.8), via schema/validate.mjs. */
export async function gateValidate() {
  const res = await validateRepo();
  if (!res.available) return { skip: 'schema/validate.mjs not written yet (task D2)' };
  return { errors: res.errors, notes: res.warnings.map((w) => `warning: ${w}`) };
}

/** Unit tests with node:test: qa's tests/unit, tooling's own tests and data's schema/test. */
export async function gateUnit() {
  const dirs = [join(ROOT, 'tests', 'unit'), join(ROOT, 'tools', 'test'), join(ROOT, 'schema', 'test'), join(ROOT, 'admin-skill', 'isthisfine-cve', 'test')];
  const files = [];
  for (const d of dirs) for (const f of await walk(d)) if (/\.test\.(mjs|js)$/.test(f)) files.push(f);
  if (!files.length) return { skip: 'no *.test.mjs files yet' };
  const r = run(process.execPath, ['--test', '--test-reporter=dot', ...files.map((f) => rel(ROOT, f))], {
    env: { ...process.env, ISTHISFINE_OFFLINE: '1', NODE_ENV: 'test' },
  });
  if (r.status === 0) return { errors: [], notes: [`${files.length} test file(s) passed`] };
  const out = (r.stdout + r.stderr)
    .split('\n')
    .filter((l) => !/^\s+at\s|node:internal|^\s*(generatedMessage|code|actual|expected|operator|diff):|^\s*[{}]\s*$/.test(l))
    .join('\n')
    .replace(/\n{3,}/g, '\n\n');
  return { errors: [`node --test failed (exit ${r.status}):\n${tail(out, 60)}`] };
}

/** Generator: two runs are byte-identical, and the committed site/ matches the output. */
export async function gateGenerate() {
  const gen = join(ROOT, 'tools', 'generate.mjs');
  if (!existsSync(gen)) return { skip: 'tools/generate.mjs not written yet (task T3)' };
  if (!existsSync(join(ROOT, 'schema', 'validate.mjs'))) return { skip: 'generator needs schema/validate.mjs (task D2)' };
  const tmp = mkdtempSync(join(tmpdir(), 'isthisfine-gen-'));
  const a = join(tmp, 'a');
  const b = join(tmp, 'b');
  const errors = [];
  try {
    for (const out of [a, b]) {
      const r = run(process.execPath, [gen, '--out', out, '--quiet']);
      if (r.status !== 0) return { errors: [`generate.mjs --out failed (exit ${r.status}):\n${tail(r.stdout + r.stderr)}`] };
    }
    const fa = (await walk(a)).map((f) => rel(a, f));
    const fb = (await walk(b)).map((f) => rel(b, f));
    if (fa.join('\n') !== fb.join('\n')) errors.push('two generator runs wrote different file lists');
    for (const f of fa) {
      if (!fb.includes(f)) continue;
      const [x, y] = await Promise.all([readFile(join(a, f)), readFile(join(b, f))]);
      if (!x.equals(y)) errors.push(`not deterministic: ${f} differs between two runs`);
    }
    // Committed site/ must equal the generator's production output.
    const { isGeneratedPath } = await import(pathToFileURL(gen).href);
    const stale = [];
    for (const f of fa) {
      const target = join(SITE, f);
      if (!(await isFile(target))) stale.push(`missing in site/: ${f}`);
      else if (!(await readFile(target)).equals(await readFile(join(a, f)))) stale.push(`out of date or hand-edited: site/${f}`);
    }
    if (typeof isGeneratedPath === 'function') {
      for (const f of (await walk(SITE)).map((p) => rel(SITE, p))) {
        if (isGeneratedPath(f) && !fa.includes(f)) stale.push(`left over (no longer generated): site/${f}`);
      }
    }
    if (stale.length) errors.push(`site/ doesn't match the generator output; run \`npm run generate\`:\n  ${stale.join('\n  ')}`);
    return { errors, notes: [`${fa.length} generated file(s), deterministic`] };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

/** Internal links in site/ HTML, site URLs in text/JSON/XML files, and {{term:id}} ids. */
export async function gateLinks() {
  const htmlFiles = await siteFiles(['.html']);
  if (!htmlFiles.length) return { skip: 'no HTML in site/' };
  const errors = [];
  let checked = 0;
  for (const file of htmlFiles) {
    const r = rel(SITE, file);
    const html = stripHtmlComments(await readText(file));
    for (const tag of startTags(html)) {
      const attrs = parseAttrs(tag.attrs);
      for (const name of ['href', 'src']) {
        if (!attrs.has(name)) continue;
        const raw = decodeEntities(attrs.get(name).trim());
        if (!raw || raw.startsWith('#') || /^(data|mailto|tel):/i.test(raw) || isJavascriptUrl(raw)) continue;
        let pathname;
        if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) {
          pathname = siteUrlToPath(raw.startsWith('//') ? `https:${raw}` : raw);
          if (pathname === null) continue; // external; checked by the third-party gate
        } else {
          pathname = new URL(raw, `https://isthisfine.com/${r}`).pathname;
        }
        checked++;
        if (!(await resolveSitePath(pathname))) errors.push(`site/${r}:${lineOf(html, tag.index)} broken link ${name}="${raw}"`);
      }
    }
  }
  // Absolute site URLs in text, XML and JSON files.
  const urlRe = /https?:\/\/(?:www\.)?isthisfine\.com(\/[^\s"'<>{}()[\]\\`]*)?/g;
  for (const file of await siteFiles(['.txt', '.xml', '.json'])) {
    const r = rel(SITE, file);
    const text = await readText(file);
    for (const m of text.matchAll(urlRe)) {
      const next = text[m.index + m[0].length];
      if (next === '<' || next === '{') continue; // a template such as /cves/<CVE-ID>.json
      const path = (m[1] || '/').replace(/[.,;:!?]+$/, '').split(/[?#]/)[0] || '/';
      checked++;
      if (!(await resolveSitePath(path))) errors.push(`site/${r}:${lineOf(text, m.index)} broken site URL ${m[0]}`);
    }
  }
  // Glossary learnMore links.
  const glossaryPath = join(DATA, 'glossary.json');
  let termIds = null;
  if (existsSync(glossaryPath)) {
    const glossary = await readJson(glossaryPath);
    const entries = Array.isArray(glossary) ? glossary : glossary.terms ?? [];
    termIds = new Set(entries.map((t) => t.id));
    for (const t of entries) {
      if (t.learnMore && !(await resolveSitePath(t.learnMore.split('#')[0]))) {
        errors.push(`data/glossary.json term "${t.id}" learnMore ${t.learnMore} doesn't exist in site/`);
      }
    }
  }
  // {{term:id}} in hand-written pages (data records are checked by the validator).
  for (const file of htmlFiles) {
    const text = await readText(file);
    for (const m of text.matchAll(/\{\{term:([^}|]*)(\|[^}]*)?\}\}/g)) {
      if (!termIds) errors.push(`site/${rel(SITE, file)} uses {{term:${m[1]}}} but data/glossary.json doesn't exist`);
      else if (!termIds.has(m[1])) errors.push(`site/${rel(SITE, file)}:${lineOf(text, m.index)} unknown glossary term {{term:${m[1]}}}`);
    }
  }
  return { errors, notes: [`${checked} link(s) checked`] };
}

/** No email-like strings anywhere in data/ or site/ (PLAN.md §2.7, §4.8). */
export async function gateEmail() {
  const errors = [];
  const files = [...(await walk(DATA)), ...(await walk(SITE))];
  for (const f of files) {
    const buf = await readFile(f);
    if (isTextFile(f)) {
      const text = buf.toString('utf8');
      const lines = text.split('\n');
      lines.forEach((line, i) => {
        const m = line.match(EMAIL_RE);
        if (m) errors.push(`${rel(ROOT, f)}:${i + 1} email-like string "${m[0].slice(0, 80)}"`);
      });
    } else {
      const m = buf.toString('latin1').match(EMAIL_RE_BINARY);
      if (m) errors.push(`${rel(ROOT, f)} (binary) contains email-like string "${m[0].slice(0, 80)}"`);
    }
  }
  return { errors, notes: [`${files.length} file(s) scanned (site/.spacefast/ excluded)`] };
}

function parseCsp(content) {
  const map = new Map();
  for (const part of content.split(';')) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name) map.set(name.toLowerCase(), values);
  }
  return map;
}

/** CSP compatibility: no inline scripts, styles, handlers or javascript: URLs; meta CSP fallback present. */
export async function gateCsp() {
  const htmlFiles = await siteFiles(['.html', '.htm']);
  if (!htmlFiles.length) return { skip: 'no HTML in site/' };
  const errors = [];
  for (const file of htmlFiles) {
    const r = `site/${rel(SITE, file)}`;
    const html = stripHtmlComments(await readText(file));
    let metaCsp = null;
    for (const tag of startTags(html)) {
      const at = `${r}:${lineOf(html, tag.index)}`;
      const attrs = parseAttrs(tag.attrs);
      if (tag.name === 'script' && !attrs.has('src')) errors.push(`${at} inline <script> (CSP script-src 'self' forbids it; use a file)`);
      if (tag.name === 'style') errors.push(`${at} inline <style> element (move it to site/assets/css/)`);
      for (const [name, value] of attrs) {
        if (/^on[a-z]+$/.test(name)) errors.push(`${at} inline event handler ${name}= on <${tag.name}>`);
        if (name === 'style') errors.push(`${at} style="" attribute on <${tag.name}>`);
        if (['href', 'src', 'action', 'formaction', 'xlink:href', 'data'].includes(name) && isJavascriptUrl(value)) {
          errors.push(`${at} javascript: URL in ${name}=`);
        }
      }
      if (tag.name === 'meta' && (attrs.get('http-equiv') || '').toLowerCase() === 'content-security-policy') {
        metaCsp = attrs.get('content') || '';
      }
    }
    if (metaCsp === null) {
      errors.push(`${r} has no <meta http-equiv="Content-Security-Policy"> fallback (PLAN.md §10.2)`);
    } else {
      const csp = parseCsp(decodeEntities(metaCsp));
      for (const [dir, want] of Object.entries(CSP_DIRECTIVES)) {
        const got = csp.get(dir);
        if (!got) errors.push(`${r} meta CSP is missing ${dir}`);
        else if ([...got].sort().join(' ') !== [...want].sort().join(' ')) errors.push(`${r} meta CSP ${dir} is "${got.join(' ')}", expected "${want.join(' ')}"`);
      }
      if (/'unsafe-|\*/.test(metaCsp)) errors.push(`${r} meta CSP contains an unsafe source or wildcard`);
      if (csp.has('frame-ancestors')) errors.push(`${r} meta CSP sets frame-ancestors, which a meta tag can't set (send it as a header)`);
    }
  }
  return { errors, notes: [`${htmlFiles.length} HTML file(s) scanned`] };
}

/** No innerHTML-family or string-eval APIs in site JavaScript (PLAN.md §2.5). */
export async function gateDomApis() {
  const jsFiles = await siteFiles(['.js', '.mjs']);
  if (!jsFiles.length) return { skip: 'no JavaScript in site/' };
  const errors = [];
  for (const file of jsFiles) {
    const src = stripJsComments(await readText(file));
    src.split('\n').forEach((line, i) => {
      for (const [re, label] of DANGEROUS_DOM) {
        if (re.test(line)) errors.push(`site/${rel(SITE, file)}:${i + 1} uses ${label}`);
      }
    });
  }
  return { errors, notes: [`${jsFiles.length} JS file(s) scanned`] };
}

/** JS + CSS under BUDGET_BYTES (300 KB) uncompressed across the site (PLAN.md §5.11). Every file counts. */
export async function gateBudget({ siteDir = SITE } = {}) {
  const files = await siteFiles(['.js', '.mjs', '.css'], siteDir);
  const total = files.reduce((n, f) => n + statSync(f).size, 0);
  const kb = (n) => `${(n / 1024).toFixed(1)} KB`;
  const note = `${files.length} file(s), ${kb(total)} of ${kb(BUDGET_BYTES)}`;
  if (total > BUDGET_BYTES) {
    const biggest = files
      .map((f) => [statSync(f).size, rel(siteDir, f)])
      .sort((x, y) => y[0] - x[0])
      .slice(0, 5)
      .map(([s, f]) => `${f} ${kb(s)}`);
    return { errors: [`JS + CSS is ${kb(total)}, over the ${kb(BUDGET_BYTES)} budget. Largest: ${biggest.join(', ')}`] };
  }
  return { errors: [], notes: [note] };
}

// Spacefast CLI use in scripts (CLAUDE.md rule 9: only space is-this-fine on tyler-team-2, previews
// with --source-type direct-upload) is checked statically by qa's tests/unit/security-static.test.mjs,
// which the unit gate runs. There is no interactive guard hook.

/** Nothing third-party in the browser; external links open safely; no npm packages in site/. */
export async function gateThirdParty() {
  const errors = [];
  const all = await siteFiles();
  for (const f of all) {
    const r = rel(SITE, f);
    if (/(^|\/)(node_modules|package\.json|package-lock\.json)(\/|$)/.test(r)) errors.push(`site/${r}: npm files must never be in site/`);
  }
  const isExternal = (v) => {
    const s = v.trim();
    if (s.startsWith('//')) return !SITE_HOSTS.includes(s.slice(2).split(/[/?#]/)[0]);
    if (!/^https?:/i.test(s)) return false;
    return siteUrlToPath(s) === null;
  };
  for (const file of all.filter((f) => /\.html?$/.test(f))) {
    const r = `site/${rel(SITE, file)}`;
    const html = stripHtmlComments(await readText(file));
    for (const tag of startTags(html)) {
      const at = `${r}:${lineOf(html, tag.index)}`;
      const attrs = parseAttrs(tag.attrs);
      for (const name of ['src', 'srcset', 'poster', 'data', 'action', 'formaction']) {
        const v = attrs.get(name);
        if (v && v.split(',').some((part) => isExternal(part.trim().split(/\s+/)[0]))) errors.push(`${at} <${tag.name} ${name}> loads from another host: ${v}`);
      }
      if (['iframe', 'embed', 'object', 'frame'].includes(tag.name)) errors.push(`${at} <${tag.name}> embeds are not allowed`);
      if (tag.name === 'link' && attrs.has('href') && isExternal(attrs.get('href'))) {
        const relv = (attrs.get('rel') || '').toLowerCase().split(/\s+/);
        if (!relv.every((x) => ['canonical', 'alternate', 'license', 'author', 'me'].includes(x))) {
          errors.push(`${at} <link rel="${attrs.get('rel')}"> loads from another host: ${attrs.get('href')}`);
        }
      }
      if (tag.name === 'a' && attrs.has('href') && isExternal(attrs.get('href'))) {
        const relv = (attrs.get('rel') || '').toLowerCase().split(/\s+/);
        if (attrs.get('target') !== '_blank' || !relv.includes('noopener') || !relv.includes('noreferrer')) {
          errors.push(`${at} external link needs target="_blank" rel="noopener noreferrer": ${attrs.get('href')}`);
        }
      }
    }
  }
  for (const file of all.filter((f) => /\.css$/.test(f))) {
    const css = (await readText(file)).replace(/\/\*[\s\S]*?\*\//g, '');
    for (const m of css.matchAll(/(@import\s+(?:url\()?|url\()\s*['"]?([^'")\s]+)/gi)) {
      if (isExternal(m[2])) errors.push(`site/${rel(SITE, file)}: CSS loads from another host: ${m[2]}`);
    }
  }
  for (const file of all.filter((f) => /\.m?js$/.test(f))) {
    const src = stripJsComments(await readText(file));
    const r = `site/${rel(SITE, file)}`;
    for (const m of src.matchAll(/\b(?:import|export)\s[^'";]*?\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]|\bimport\s+['"]([^'"]+)['"]/g)) {
      const spec = m[1] ?? m[2] ?? m[3];
      if (isExternal(spec)) errors.push(`${r}:${lineOf(src, m.index)} imports from another host: ${spec}`);
      else if (!/^(\.{1,2}\/|\/)/.test(spec)) errors.push(`${r}:${lineOf(src, m.index)} bare module specifier "${spec}" (no npm packages in the browser)`);
    }
    for (const m of src.matchAll(/\b(fetch|EventSource|WebSocket|sendBeacon)\s*\(\s*['"`]((?:https?|wss?):\/\/[^'"`]+)/g)) {
      if (isExternal(m[2].replace(/^wss?:/, 'https:'))) errors.push(`${r}:${lineOf(src, m.index)} ${m[1]} to another host: ${m[2]}`);
    }
  }
  return { errors, notes: [`${all.length} file(s) scanned`] };
}

// ---------------------------------------------------------------- published record schema (PLAN.md §14, S2)

/**
 * Every generated /cves/<ID>.json starts with "$schema" and validates against the published schema
 * served at site/schema/cve.schema.json. Checks the committed site/ files and, so a drafts preview
 * can't ship a bad record either, an in-memory drafts build.
 */
export async function gateSchema({ siteDir = SITE, publishedSchema } = {}) {
  const ps = await import('./lib/published-schema.mjs');
  const src = publishedSchema ?? ps.PUBLISHED_SCHEMA_SRC;
  if (!existsSync(src)) return { skip: 'schema/cve.published.schema.json not written yet (task S1)' };
  const errors = [];
  let published;
  try {
    published = ps.loadPublishedSchema(src);
  } catch (err) {
    return { errors: [`${rel(ROOT, src)}: ${err.message}`] };
  }
  const servedPath = join(siteDir, ps.PUBLISHED_SCHEMA_PATH);
  let served = published;
  if (!(await isFile(servedPath))) errors.push(`site/${ps.PUBLISHED_SCHEMA_PATH} is missing; run \`npm run generate\``);
  else {
    const text = await readText(servedPath);
    if (text !== published.text) errors.push(`site/${ps.PUBLISHED_SCHEMA_PATH} differs from ${rel(ROOT, src)}; run \`npm run generate\``);
    try {
      served = ps.loadPublishedSchema(servedPath);
    } catch (err) {
      return { errors: [...errors, `site/${ps.PUBLISHED_SCHEMA_PATH}: ${err.message}`] };
    }
  }
  let n = 0;
  const cveDir = join(siteDir, 'cves');
  for (const f of (await walk(cveDir)).filter((p) => /\/CVE-\d{4}-\d{4,}\.json$/.test(p)).sort()) {
    const r = `site/${rel(siteDir, f)}`;
    let rec;
    try {
      rec = JSON.parse(await readText(f));
    } catch (err) {
      errors.push(`${r}: not valid JSON (${err.message})`);
      continue;
    }
    errors.push(...ps.checkServedRecord(rec, served, r));
    n++;
  }
  const { build } = await import('./generate.mjs');
  const { files } = await build({ drafts: true, siteDir, publishedSchema: src });
  let d = 0;
  for (const [p, text] of files) {
    if (!/^cves\/CVE-\d{4}-\d{4,}\.json$/.test(p)) continue;
    errors.push(...ps.checkServedRecord(JSON.parse(text), published, `drafts build: site/${p}`));
    d++;
  }
  return { errors, notes: [`${n} record(s) in site/, ${d} in a drafts build`] };
}

// ---------------------------------------------------------------- shell consistency (PLAN.md §14)

/** Whitespace-normalised shell block with nav aria-current marks removed. */
export function normalizeShell(block) {
  return block.replace(/\s+aria-current="[^"]*"/g, '').replace(/\s+/g, ' ').replace(/> </g, '><').trim();
}

/** Where two normalised strings first differ, with a little context from each. */
function firstDiff(a, b) {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  const ctx = (s) => JSON.stringify(s.slice(Math.max(0, i - 30), i + 50));
  return `expected …${ctx(a)}… got …${ctx(b)}…`;
}

async function gateShell() {
  const canonicalFile = join(SITE, 'index.html');
  if (!existsSync(canonicalFile)) return { skip: 'site/index.html does not exist yet' };
  const canon = shellBlocks(await readText(canonicalFile));
  if (!canon.header || !canon.footer) return { errors: ['site/index.html has no canonical skip-link/header or footer block'] };
  const want = { header: normalizeShell(canon.header), footer: normalizeShell(canon.footer) };
  const errors = [];
  const pages = (await walk(SITE)).filter((f) => f.endsWith('.html') && f !== canonicalFile);
  for (const file of pages) {
    const got = shellBlocks(await readText(file));
    for (const part of ['header', 'footer']) {
      const label = part === 'header' ? 'skip link + <header>' : '<footer>';
      if (!got[part]) errors.push(`site/${rel(SITE, file)} is missing the shared ${label}`);
      else if (normalizeShell(got[part]) !== want[part]) errors.push(`site/${rel(SITE, file)} ${label} differs from site/index.html: ${firstDiff(want[part], normalizeShell(got[part]))}`);
    }
  }
  return { errors, notes: [`${pages.length} page(s) compared with site/index.html`] };
}

// Generated outputs in site/ (PLAN.md §3). Kept here too so ownership works before generate.mjs exists.
const GENERATED_RE = /^site\/(cve\/[^/]+\/index\.html|cves\/|schema\/|glossary\.json$|feed\.xml$|sitemap\.xml$|reviewers\/index\.html$|hall-of-hype\/index\.html$)/;

/** Owner of a repo path per PLAN.md §11.2, so a failure names who should fix it. */
export function ownerOf(path) {
  if (GENERATED_RE.test(path)) return 'tooling (generated; fix data/ or the templates, then npm run generate)';
  if (/^site\/(index\.html$|assets\/(css|js)\/)/.test(path)) return 'frontend';
  if (/^site\/(learn|agents|privacy)\/|^site\/(404\.html|llms\.txt|robots\.txt|_headers|sf\.jsonc)$/.test(path)) return 'content';
  if (/^site\/assets\/reviewers\//.test(path)) return 'tooling (admin skill)';
  if (/^(schema|data)\//.test(path)) return 'data';
  if (/^(tools|admin-skill)\/|^package\.json$|^playwright\.config\./.test(path)) return 'tooling';
  if (/^tests\//.test(path)) return 'qa';
  return null;
}

function withOwner(msg) {
  const m = msg.match(/^(?:package\.json|[a-z][\w.-]*\/[^\s:()]*)/);
  const owner = m && ownerOf(m[0]);
  return owner ? `${msg} [owner: ${owner}]` : msg;
}

export const GATES = [
  ['validate', 'schema + cross-record validation (§4.8)', gateValidate],
  ['unit', 'unit tests: rule engine, mini-markup, validator, tooling', gateUnit],
  ['generate', 'generator determinism; site/ matches data/', gateGenerate],
  ['links', 'internal links and glossary terms', gateLinks],
  ['email', 'no email addresses in data/ or site/', gateEmail],
  ['csp', 'CSP: no inline scripts, styles or handlers; meta fallback', gateCsp],
  ['dom', 'no innerHTML-family APIs in site JS', gateDomApis],
  ['budget', 'JS + CSS size budget (§5.11)', gateBudget],
  ['thirdparty', 'nothing third-party in the browser; safe external links', gateThirdParty],
  ['schema', 'every /cves/<ID>.json has "$schema" and matches the published schema', gateSchema],
  ['shell', 'shared header and footer match site/index.html', gateShell],
];

async function main() {
  const only = process.argv.slice(2).filter((a) => !a.startsWith('-'));
  const gates = only.length ? GATES.filter(([key]) => only.some((o) => key.includes(o))) : GATES;
  let failed = 0;
  let skipped = 0;
  const started = Date.now();
  for (const [, label, fn] of gates) {
    let res;
    try {
      res = await fn();
    } catch (err) {
      res = { errors: [`gate crashed: ${err?.stack || err}`] };
    }
    if (res.skip) {
      skipped++;
      console.log(`SKIP  ${label}: ${res.skip}`);
      continue;
    }
    const errs = res.errors || [];
    const notes = res.notes?.length ? ` (${res.notes.join('; ')})` : '';
    if (errs.length) {
      failed++;
      console.log(`FAIL  ${label}${notes}`);
      for (const e of errs.slice(0, 50)) console.log(`      - ${withOwner(e).replace(/\n/g, '\n        ')}`);
      if (errs.length > 50) console.log(`      … and ${errs.length - 50} more`);
    } else {
      console.log(`PASS  ${label}${notes}`);
    }
  }
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${gates.length - failed - skipped} passed, ${failed} failed, ${skipped} skipped (${secs}s)`);
  process.exit(failed ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await main();
