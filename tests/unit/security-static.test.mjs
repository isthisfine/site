// Static security scans over the published tree and the tooling (PLAN.md §2, §4.8, §9, §10.3).
// These overlap tools/check.mjs on purpose: qa's copy is the independent second opinion.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { existsSync, readFileSync } from 'node:fs';
import { ROOT, SITE, DATA, TOOLS, walk, read, rel, isBinary, stripHtmlComments, lineOf } from './helpers.mjs';
import { ALLOWED_HOSTS, USER_CONTENT_WILDCARDS, cspSourceProblems, hostAllowed } from './csp-policy.mjs';

// The CSP from PLAN.md §2.4, kept here verbatim so a drift in any copy is caught.
export const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
  "font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const META_CSP = CSP.split(';').map((s) => s.trim()).filter((d) => !d.startsWith('frame-ancestors')).join('; ');
const OWN_HOSTS = new Set(['isthisfine.com', 'www.isthisfine.com']);

const htmlFiles = () => [
  ...walk(SITE, { exts: ['.html', '.htm'] }),
  ...walk(join(TOOLS, 'templates'), { exts: ['.html', '.htm', '.tpl', '.mustache'] }),
];
const jsFiles = () => walk(join(SITE, 'assets', 'js'), { exts: ['.js', '.mjs'] });
const siteJsFiles = () => walk(SITE, { exts: ['.js', '.mjs'] });
const cssFiles = () => walk(SITE, { exts: ['.css'] });

/** Remove JS comments (good enough for scanning; doesn't need to be a full lexer). */
function stripJsComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:'"`\\])\/\/[^\n]*/g, '$1');
}

/** Yield every start tag in an HTML string, with its name, raw text and index. */
function* tags(html) {
  const re = /<([a-zA-Z][a-zA-Z0-9:-]*)(\s[^>]*)?>/g;
  let m;
  while ((m = re.exec(html))) yield { name: m[1].toLowerCase(), attrs: m[2] || '', raw: m[0], index: m.index };
}
function attr(attrs, name) {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(attrs);
  return m ? (m[1] ?? m[2] ?? m[3]) : null;
}
const isTemplatePlaceholder = (v) => /\{\{|\$\{|<%/.test(v);

function report(problems) {
  assert.equal(problems.length, 0, `\n  ${problems.join('\n  ')}\n`);
}

test('no innerHTML-family APIs, eval or string-to-code in site JS', () => {
  const banned = [
    /\.innerHTML\b/, /\.outerHTML\b/, /\binsertAdjacentHTML\b/, /\bdocument\.write(ln)?\b/,
    /\beval\s*\(/, /\bnew\s+Function\s*\(/, /\bcreateContextualFragment\b/, /\bDOMParser\b/,
    /\bsrcdoc\b/, /\bset(Timeout|Interval)\s*\(\s*['"`]/, /\.setHTML(Unsafe)?\s*\(/, /\bparseHTMLUnsafe\b/,
  ];
  const problems = [];
  for (const f of siteJsFiles()) {
    const src = stripJsComments(read(f));
    for (const re of banned) {
      const m = re.exec(src);
      if (m) problems.push(`${rel(f)}:${lineOf(src, m.index)} uses ${m[0]}`);
    }
  }
  report(problems);
});

test("no setAttribute('style') or inline-handler wiring in site JS (blocked by CSP)", () => {
  const problems = [];
  for (const f of siteJsFiles()) {
    const src = stripJsComments(read(f));
    for (const re of [/setAttribute\s*\(\s*['"`]style['"`]/, /setAttribute\s*\(\s*['"`]on[a-z]+['"`]/, /\.style\.cssText\s*=/]) {
      const m = re.exec(src);
      if (m) problems.push(`${rel(f)}:${lineOf(src, m.index)} uses ${m[0]}`);
    }
  }
  report(problems);
});

test('HTML has no inline scripts, inline handlers, style attributes, <style> blocks or javascript: URLs', () => {
  const problems = [];
  for (const f of htmlFiles()) {
    const html = stripHtmlComments(read(f));
    for (const t of tags(html)) {
      const at = `${rel(f)}:${lineOf(html, t.index)}`;
      if (t.name === 'script') {
        const type = (attr(t.attrs, 'type') || '').toLowerCase();
        const src = attr(t.attrs, 'src');
        const close = html.indexOf('</script>', t.index);
        const body = close === -1 ? '' : html.slice(t.index + t.raw.length, close).trim();
        if (type === 'application/ld+json') continue; // data block, not executed; CSP doesn't apply
        if (!src) problems.push(`${at} inline <script> without src`);
        else if (body) problems.push(`${at} <script src> with inline body`);
      }
      if (t.name === 'style') problems.push(`${at} inline <style> block`);
      const handler = /\son[a-z]+\s*=/i.exec(t.attrs);
      if (handler) problems.push(`${at} inline handler ${handler[0].trim()} on <${t.name}>`);
      if (/\sstyle\s*=/i.test(t.attrs)) problems.push(`${at} style="" attribute on <${t.name}>`);
      for (const a of ['href', 'src', 'action', 'formaction', 'xlink:href', 'data']) {
        const v = attr(t.attrs, a);
        if (v && /^\s*(javascript|vbscript|data:text\/html)/i.test(v)) problems.push(`${at} ${a}="${v}"`);
      }
    }
  }
  report(problems);
});

test('resource-loading elements are same-origin and relative (no third-party, no hard-coded host)', () => {
  // Absolute isthisfine.com URLs on <script>/<link rel=stylesheet>/<img> would be cross-origin on a
  // preview host and blocked by the CSP, so loading elements must use relative URLs.
  const loaders = { script: ['src'], img: ['src', 'srcset'], source: ['src', 'srcset'], iframe: ['src'],
    frame: ['src'], object: ['data'], embed: ['src'], video: ['src', 'poster'], audio: ['src'], track: ['src'],
    image: ['href', 'xlink:href'], use: ['href', 'xlink:href'], input: ['src'] };
  const loadingRels = /\b(stylesheet|icon|apple-touch-icon|preload|modulepreload|prefetch|preconnect|dns-prefetch|manifest|mask-icon)\b/i;
  const problems = [];
  for (const f of htmlFiles()) {
    const html = stripHtmlComments(read(f));
    for (const t of tags(html)) {
      const at = `${rel(f)}:${lineOf(html, t.index)}`;
      const check = (a) => {
        const v = attr(t.attrs, a);
        if (!v || isTemplatePlaceholder(v)) return;
        for (const part of v.split(',')) {
          const u = part.trim().split(/\s+/)[0];
          if (/^([a-z][a-z0-9+.-]*:)?\/\//i.test(u) && !u.startsWith('data:'))
            problems.push(`${at} <${t.name} ${a}="${u}"> loads from an absolute URL`);
        }
      };
      if (loaders[t.name]) loaders[t.name].forEach(check);
      if (t.name === 'link' && loadingRels.test(attr(t.attrs, 'rel') || '')) check('href');
      if (t.name === 'iframe' || t.name === 'frame' || t.name === 'embed' || t.name === 'object')
        problems.push(`${at} <${t.name}> embeds are not allowed`);
    }
  }
  for (const f of cssFiles()) {
    const css = read(f).replace(/\/\*[\s\S]*?\*\//g, '');
    const re = /(@import\s+(?:url\()?\s*['"]?|url\(\s*['"]?)((?:[a-z][a-z0-9+.-]*:)?\/\/[^'")\s]+)/gi;
    let m;
    while ((m = re.exec(css))) problems.push(`${rel(f)}:${lineOf(css, m.index)} loads ${m[2]}`);
  }
  report(problems);
});

test('site JS makes no cross-origin or beacon-style requests (answers never leave the browser)', () => {
  const problems = [];
  for (const f of siteJsFiles()) {
    const src = stripJsComments(read(f));
    const patterns = [
      /\bnavigator\.sendBeacon\b/, /\bXMLHttpRequest\b/, /\bnew\s+WebSocket\b/, /\bnew\s+EventSource\b/,
      /\bfetch\s*\(\s*['"`](?:[a-z]+:)?\/\//i, /\bimport\s*\(\s*['"`](?:[a-z]+:)?\/\//i,
      /\bimport\s+[^'"`]*from\s*['"`](?:[a-z]+:)?\/\//i, /\bmethod\s*:\s*['"`](POST|PUT|PATCH|DELETE)['"`]/i,
      /\bnew\s+Image\s*\(/, /\bdocument\.cookie\b/,
    ];
    for (const re of patterns) {
      const m = re.exec(src);
      if (m) problems.push(`${rel(f)}:${lineOf(src, m.index)} ${m[0]}`);
    }
  }
  report(problems);
});

test('external links open in a new tab with rel="noopener noreferrer"', () => {
  const problems = [];
  for (const f of htmlFiles()) {
    const html = stripHtmlComments(read(f));
    for (const t of tags(html)) {
      if (t.name !== 'a') continue;
      const href = attr(t.attrs, 'href');
      if (!href || isTemplatePlaceholder(href)) continue;
      const m = /^(?:https?:)?\/\/([^/:?#]+)/i.exec(href);
      if (!m || OWN_HOSTS.has(m[1].toLowerCase())) continue;
      const relv = (attr(t.attrs, 'rel') || '').toLowerCase().split(/\s+/);
      const at = `${rel(f)}:${lineOf(html, t.index)} <a href="${href}">`;
      if (attr(t.attrs, 'target') !== '_blank') problems.push(`${at} missing target="_blank"`);
      if (!relv.includes('noopener') || !relv.includes('noreferrer')) problems.push(`${at} missing rel="noopener noreferrer"`);
    }
  }
  report(problems);
});

// External links created by JS are checked on the rendered DOM in tests/e2e/security.spec.mjs,
// which is exact; a static heuristic here gave false positives on in-page #ref links.

test('every published HTML page carries the CSP meta fallback (without frame-ancestors)', () => {
  const problems = [];
  for (const f of walk(SITE, { exts: ['.html'] })) {
    const html = read(f);
    const m = /<meta\s+http-equiv\s*=\s*["']Content-Security-Policy["']\s+content\s*=\s*"([^"]*)"/i.exec(html)
      || /<meta\s+content\s*=\s*"([^"]*)"\s+http-equiv\s*=\s*["']Content-Security-Policy["']/i.exec(html);
    if (!m) { problems.push(`${rel(f)} has no CSP <meta>`); continue; }
    const norm = (s) => s.split(';').map((d) => d.trim().replace(/\s+/g, ' ')).filter(Boolean).sort().join('; ');
    if (/frame-ancestors/.test(m[1])) problems.push(`${rel(f)} CSP meta contains frame-ancestors (ignored in meta)`);
    if (norm(m[1].replace(/frame-ancestors[^;]*;?/, '')) !== norm(META_CSP))
      problems.push(`${rel(f)} CSP meta differs from PLAN.md §2.4:\n      got:  ${m[1]}\n      want: ${META_CSP}`);
  }
  report(problems);
});

// CLAUDE.md rule 3 (owner, 2026-11-24): Spacefast, Automattic and LinkedIn hosts may be added when a feature
// needs them. Nothing does yet, so the CSP tests above still require exactly ours; this guard is for the day one is
// added: every non-'self' source must be a PLAN.md §2 rule 3 host, by host, never scheme-wide.
test('every CSP source is self, data: in img-src, or a PLAN.md §2 rule 3 host (never scheme-wide)', () => {
  const problems = [];
  const csps = [];
  const headers = join(SITE, '_headers');
  if (existsSync(headers)) read(headers).split('\n').forEach((l, i) => {
    const m = /^\s*Content-Security-Policy\s*:\s*(.+)$/i.exec(l);
    if (m) csps.push([`site/_headers:${i + 1}`, m[1]]);
  });
  const sfj = join(SITE, 'sf.jsonc');
  if (existsSync(sfj)) {
    const cfg = JSON.parse(read(sfj).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"\\])\/\/.*$/gm, '$1').replace(/,(\s*[}\]])/g, '$1'));
    for (const block of cfg.headers ?? []) for (const h of block.headers ?? [])
      if (/^content-security-policy$/i.test(h.key)) csps.push([`site/sf.jsonc headers ${block.source}`, h.value]);
  }
  for (const f of walk(SITE, { exts: ['.html'] })) {
    const m = /<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*content\s*=\s*"([^"]*)"/i.exec(read(f))
      || /<meta\b[^>]*content\s*=\s*"([^"]*)"[^>]*http-equiv\s*=\s*["']Content-Security-Policy["']/i.exec(read(f));
    if (m) csps.push([rel(f), m[1]]);
  }
  assert.ok(csps.length > 1, 'found no CSPs to check');
  for (const [where, csp] of csps) for (const p of cspSourceProblems(csp)) problems.push(`${where}: ${p}`);
  report(problems);
});

test('CSP source guard self-check', () => {
  const ok = [
    "default-src 'none'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
    "img-src 'self' data: https://gravatar.com https://*.gravatar.com https://i0.wp.com https://*.space.fast",
    "script-src 'self' https://api.spacefast.com; connect-src 'self' https://cast.spacefast.com wss://cast.spacefast.com",
    "img-src https://media.licdn.com https://*.wordpress.com",
    "script-src https://*.spacefast.com",
  ];
  for (const c of ok) assert.deepEqual(cspSourceProblems(c), [], c);
  const bad = [
    ["img-src https:", /scheme-wide/], ["script-src *", /scheme-wide/], ["connect-src wss:", /scheme-wide/],
    ["script-src 'unsafe-inline'", /only 'self'/], ["script-src 'unsafe-eval'", /only 'self'/],
    ["script-src 'nonce-abc'", /only 'self'/], ["script-src 'strict-dynamic'", /only 'self'/],
    ["script-src data:", /only in img-src/], ["script-src blob:", /scheme-wide/],
    ["img-src https://cdn.jsdelivr.net", /not a PLAN/], ["img-src https://fonts.gstatic.com", /not a PLAN/],
    ["img-src https://evilgravatar.com", /not a PLAN/], ["img-src https://gravatar.com.evil.example", /not a PLAN/],
    ["img-src https://*.com", /not a PLAN/], ["img-src https://*", /not a PLAN/],
    ["img-src gravatar.com", /name the scheme/], ["img-src http://gravatar.com", /only https/],
    ["script-src wss://cast.spacefast.com", /only https/], ["img-src https://gravatar.com:*", /port wildcards/],
    ["script-src https://*.space.fast", /anyone can publish/], ["connect-src https://*.wordpress.com", /anyone can publish/],
    ["frame-src https://*.space.fast", /anyone can publish/],
    ["frame-ancestors https://*.spacefast.com", /must stay 'none'/], ["base-uri 'self'", /must stay 'none'/],
  ];
  for (const [c, why] of bad) assert.match(cspSourceProblems(c).join('\n'), why, c);
  assert.ok(hostAllowed('media.licdn.com') && hostAllowed('api.spacefast.com') && !hostAllowed('licdn.com.evil.example'));
});

test('the CSP allowlist matches PLAN.md §2 rule 3 exactly', () => {
  const plan = read(join(ROOT, 'PLAN.md'));
  const rule = /^3\. \*\*Third-party in the browser[^\n]*/m.exec(plan);
  assert.ok(rule, 'PLAN.md §2 rule 3 not found');
  const listed = [...rule[0].matchAll(/`(\*?\.?[a-z0-9.-]+\.[a-z]+)`/g)].map((m) => m[1]).filter((h) => !h.includes('sf.jsonc'));
  // Rule 3 names some hosts twice (the list, then the img/media-only sentence), so compare as sets.
  assert.deepEqual([...new Set(listed)].sort(), [...ALLOWED_HOSTS].sort(), 'tests/unit/csp-policy.mjs ALLOWED_HOSTS drifted from PLAN.md §2 rule 3');
  for (const w of USER_CONTENT_WILDCARDS) assert.ok(ALLOWED_HOSTS.includes(w));
  // "The two user-content wildcards, `*.space.fast` … and `*.wordpress.com` …, are allowed only in `img-src` and
  // `media-src`." The guard must restrict exactly the wildcards that sentence names.
  const sentence = /The two user-content wildcards,([\s\S]*?)are allowed only in `img-src` and `media-src`/.exec(rule[0]);
  assert.ok(sentence, 'PLAN.md rule 3 no longer limits the user-content wildcards to img-src and media-src');
  const named = [...sentence[1].matchAll(/`(\*\.[a-z0-9.-]+)`/g)].map((m) => m[1]);
  assert.deepEqual([...named].sort(), [...USER_CONTENT_WILDCARDS].sort(), 'USER_CONTENT_WILDCARDS drifted from PLAN.md rule 3');
});

// On Spacefast the header CSP is widened by the platform (I10, Q4 capture 2026-11-24), so the meta CSP is the
// policy that actually keeps third parties out: browsers enforce both. A meta CSP only governs what the parser
// meets after it, so it must come before every script, stylesheet, image or other fetch in the document.
test('the CSP meta comes before anything that loads (it is the real backstop on the host)', () => {
  const problems = [];
  for (const f of walk(SITE, { exts: ['.html'] })) {
    const html = stripHtmlComments(read(f));
    const csp = html.search(/<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["']/i);
    if (csp < 0) continue; // the meta test above reports it
    const first = html.search(/<(script|link|img|iframe|object|embed|video|audio|source|base)\b/i);
    if (first >= 0 && first < csp) problems.push(`${rel(f)}: ${html.slice(first, first + 60)} comes before the CSP meta`);
    if (!/^\s*<!doctype html>\s*<html[^>]*>\s*<head>\s*(<meta\s+charset[^>]*>\s*)?(<meta\s+name="viewport"[^>]*>\s*)?<meta\s+http-equiv/i.test(html))
      problems.push(`${rel(f)}: the CSP meta should be the first element in <head> after charset and viewport`);
  }
  report(problems);
});

// I10: the host injects /__spacefast/sdk.js and widens the header CSP unless the project config turns injection
// off (docs: config-file, "Superpowers"). Spacefast reads the config from the project directory and never serves it.
// serve.mjs can't reproduce the injection, so this guards the switch; Q4's live capture checks the result.
const CONFIG_NAMES = ['spacefast.config.ts', 'sf.jsonc', 'spacefast.jsonc', 'spacefast.json', 'sf.json', '.sf/sf.json', '.sf/config.jsonc', '.sf/config.json'];
// Anywhere in the repo, not just ROOT and site/: hosted Git builds evaluate a committed spacefast.config.ts (it is
// code) and read a `build` block, so a pull request must not be able to add one elsewhere (PLAN.md §10.4, §14).
const isConfigPath = (r) => CONFIG_NAMES.some((n) => r === n || r.endsWith(`/${n}`));
const projectConfigs = () => walk(ROOT).filter((p) => isConfigPath(rel(p)));
// I10a (fixed in ed62a2a, confirmed on preview v4): publishing `site` reads site/sf.jsonc, and with it the
// sdk.js tag and the head/share-image blocks are gone. This keeps that file present, winning and switched off.
test('site/sf.jsonc exists, is the only project config, and disables platform injection (I10a)', () => {
  const found = projectConfigs();
  const want = join(SITE, 'sf.jsonc');
  assert.ok(existsSync(want), 'site/sf.jsonc is missing: without it the host injects /__spacefast/sdk.js and widens the CSP (I10)');
  // Any other config name in site/ either shadows sf.jsonc (earlier in the discovery order) or is silently ignored;
  // one anywhere else could steer a hosted build from the repo. Allow exactly one.
  assert.deepEqual(found.map(rel), ['site/sf.jsonc'], `exactly one project config, site/sf.jsonc; found: ${found.map(rel).join(', ')}`);
  const text = read(want).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"\\])\/\/.*$/gm, '$1').replace(/,(\s*[}\]])/g, '$1');
  let cfg;
  try { cfg = JSON.parse(text); } catch (e) { assert.fail(`site/sf.jsonc is not valid JSONC: ${e.message}`); }
  const sp = cfg.superpowers ?? {};
  assert.equal(sp.enabled, false, 'site/sf.jsonc: superpowers.enabled must be false');
  assert.equal(sp.disable_all_injection, true, 'site/sf.jsonc: superpowers.disable_all_injection must be true');
  for (const k of ['googleAnalytics', 'googleTagManager']) assert.notEqual(sp[k]?.enabled, true, `site/sf.jsonc: ${k} must stay off`);
  assert.ok(!(sp.javascriptTags ?? []).length, 'site/sf.jsonc: no javascriptTags');
  for (const k of ['runtime', 'crons', 'connectors', 'templates', 'build']) assert.equal(cfg[k], undefined, `site/sf.jsonc: no ${k} (static only, no build step)`);
  if (cfg.space !== undefined) assert.equal(cfg.space, 'is-this-fine', 'site/sf.jsonc: space must be is-this-fine');
  if (cfg.access !== undefined) assert.fail('site/sf.jsonc: access is a Space setting for the owner, not the repo');
});

test('no email addresses anywhere in data/ or site/ (PLAN.md §4.8)', () => {
  const EMAIL = /[^\s@]+@[^\s@]+\.[^\s@]+/;
  const problems = [];
  // Binaries (avatars can carry EXIF/XMP text) get a stricter ASCII form, since random bytes match the loose one.
  const EMAIL_BIN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;
  for (const f of [...walk(DATA), ...walk(SITE)]) {
    if (isBinary(f)) {
      const m = EMAIL_BIN.exec(readFileSync(f).toString('latin1'));
      if (m) problems.push(`${rel(f)} byte ${m.index} matches the email pattern (strip metadata from the image)`);
      continue;
    }
    const lines = read(f).split('\n');
    lines.forEach((line, i) => {
      const m = EMAIL.exec(line);
      // Report the location, never the matched string itself, so the test output carries no address.
      if (m) problems.push(`${rel(f)}:${i + 1} col ${m.index + 1} matches the email pattern`);
    });
  }
  report(problems);
});

test('no package is ever served to the browser (no node_modules, package.json or bare imports in site/)', () => {
  const problems = [];
  for (const name of ['package.json', 'package-lock.json', 'node_modules'])
    if (existsSync(join(SITE, name))) problems.push(`site/${name} exists`);
  for (const f of siteJsFiles()) {
    const src = stripJsComments(read(f));
    const re = /\b(?:import|export)\b[^'"`;]*?from\s*['"`]([^'"`]+)['"`]|\bimport\s*\(\s*['"`]([^'"`]+)['"`]|^\s*import\s*['"`]([^'"`]+)['"`]/gm;
    let m;
    while ((m = re.exec(src))) {
      const spec = m[1] || m[2] || m[3];
      if (!/^(\.{1,2}\/|\/)/.test(spec)) problems.push(`${rel(f)}:${lineOf(src, m.index)} bare import "${spec}"`);
    }
  }
  report(problems);
});

// ---- sf calls (CLAUDE.md rule 9: any sf command, but only on is-this-fine / tyler-team-2) ----------------------------------------------

/** Script files that could invoke the Spacefast CLI. */
function scriptFiles() {
  const exts = ['.mjs', '.js', '.cjs', '.ts', '.sh', '.bash', '.zsh', '.py'];
  return [...walk(TOOLS, { exts }), ...walk(join(ROOT, 'tests'), { exts })]
    .filter((f) => !f.endsWith('security-static.test.mjs'));
}

// Every sf subcommand (from `sf --help`, CLI 0.9.0). A string `sf <one of these>` is a command, not prose.
const SF_SUBCOMMANDS = 'publish|migrate|init|build|dev|redeploy|continue|spaces|versions|promote|rollback|channels|builds|apply|' +
  'operations|status|inspect|open|logs|analytics|activity|fetch|runtime|domains|env|rules|routing|git|source|crons|storage|db|' +
  'share|access|users|teams|transfers|api-keys|zero|connectors|pages|design|content|comments|functions|wp|login|logout|link|unlink|docs|help';

export function findSfCalls(src) {
  const patterns = [
    // child_process with 'sf' as the program: spawn('sf', …), execFile("sf", …), exec('sf publish …')
    /\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync|fork|execa|\$)\s*\(\s*(['"`])sf(?:\1|\s)/g,
    // 'sf' bound to a variable or handed over as the program name: const SF = 'sf'; [ 'sf', [ … ] ]
    /(?:=|:)\s*(['"`])sf\1|(['"`])sf\2\s*,\s*\[/g,
    // A shell command string or line: `sf <subcommand>` at command position (start, after ; & | ( ` or a quote)
    new RegExp(`(?:^|[;&|(\`'"]|\\$\\()\\s*(?:[A-Za-z_][A-Za-z0-9_]*=\\S*\\s+)*(?:npx\\s+|exec\\s+|command\\s+)?sf\\s+(?:--?[a-z-]+\\s+)*(?:${SF_SUBCOMMANDS})\\b`, 'gm'),
  ];
  const seen = new Set();
  const calls = [];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(src))) {
      const start = m.index;
      const line = lineOf(src, start);
      if (seen.has(line)) continue;
      seen.add(line);
      let end = src.indexOf('\n\n', start);
      if (end === -1 || end - start > 600) end = Math.min(src.length, start + 600);
      calls.push({ index: start, text: src.slice(start, end) });
    }
  }
  return calls.sort((a, b) => a.index - b.index);
}

const OUR_SPACE = 'is-this-fine';
const OUR_TEAM = 'tyler-team-2';

/**
 * CLAUDE.md rule 9 (owner, 2026-11-24): scripts may run any sf command, but never against another space.
 * So an explicit space or team (flag or SPACEFAST_* env) must name ours, literally. A value the scan can't
 * read (a variable, an expression) can't be shown to be ours, so it's a problem too.
 */
export function sfCallProblem(text) {
  // Window from the `sf` token to the first statement end (`;` at line end or a closing `)` / `]` line).
  const stmt = text.split(/\)\s*;?\s*\n|\]\s*[,;)]?\s*\n|;\s*\n/)[0];
  const Q = `['"\`]`;
  // (sep) is `', '` inside a JS argv array, or `=` / whitespace in a shell string; in an array an unquoted value is a variable.
  const flagRe = (flag) => new RegExp(`${flag}(${Q}\\s*,\\s*|=|\\s+)(${Q}?)([^'"\`\\s,\\])]*)`, 'g');
  const checks = [
    ['--space', OUR_SPACE, flagRe('--space')],
    ['--team', OUR_TEAM, flagRe('--team')],
    ['-T', OUR_TEAM, new RegExp(`(?:^|[\\s'"\`\\[,])-T(${Q}\\s*,\\s*|=|\\s+)(${Q}?)([^'"\`\\s,\\])]*)`, 'g')],
    ['SPACEFAST_SPACE', OUR_SPACE, new RegExp(`SPACEFAST_SPACE${Q}?(\\s*[:=]\\s*)(${Q}?)([^'"\`\\s,}]*)`, 'g')],
    ['SPACEFAST_TEAM', OUR_TEAM, new RegExp(`SPACEFAST_TEAM${Q}?(\\s*[:=]\\s*)(${Q}?)([^'"\`\\s,}]*)`, 'g')],
  ];
  for (const [flag, ours, re] of checks) {
    for (const m of stmt.matchAll(re)) {
      const [, sep, quote, value] = m;
      const inArray = /,/.test(sep) || /:/.test(sep);
      const literal = quote !== '' || (!inArray && /^[a-z0-9-]+$/i.test(value));
      if (!value || !literal || /^\$|\$\{/.test(value)) return `${flag} with a value the scan can't read; name ${ours} literally`;
      if (value !== ours) return `${flag} ${value} is not ${ours} (CLAUDE.md rule 9: never touch another space)`;
    }
  }
  return null;
}

test('sf-call scanner self-check', () => {
  // Any command on our linked space is fine now (rule 9).
  for (const ok of [
    "spawn('sf', ['publish', 'site', '--target', 'preview', '--json'])\n",
    "spawn('sf', ['promote', 'ver_1', '--yes'])\n",
    'sf status --json\n',
    "spawn('sf', ['publish', 'site', '--space', 'is-this-fine'])\n",
    'sf publish site --space=is-this-fine -T tyler-team-2\n',
    "execFileSync('sf', ['versions', 'list', '--team', 'tyler-team-2'])\n",
    "spawn('sf', ['status'], { env: { ...process.env, SPACEFAST_SPACE: 'is-this-fine' } })\n",
  ]) assert.equal(sfCallProblem(ok), null, ok);
  for (const [bad, why] of [
    ["spawn('sf', ['publish', 'site', '--space', 'other-space'])\n", /--space other-space is not is-this-fine/],
    ['sf publish site --space=other\n', /--space other is not/],
    ['sf promote v1 -T another-team\n', /-T another-team is not tyler-team-2/],
    ["execSync('sf versions list --team someone-else')\n", /--team someone-else/],
    ["spawn('sf', ['publish', 'site', '--space', space])\n", /can't read/],
    ['sf publish site --space "$SPACE"\n', /can't read/],
    ["spawn('sf', ['status'], { env: { SPACEFAST_SPACE: 'elsewhere' } })\n", /SPACEFAST_SPACE elsewhere/],
    ['SPACEFAST_TEAM=other sf status\n', /SPACEFAST_TEAM other/],
    ["spawn('sf', ['publish', 'site', '--space', 'is-this-fine', '-T', 'nope'])\n", /-T nope/],
  ]) assert.match(sfCallProblem(bad) ?? '', why, bad);
  assert.equal(findSfCalls("const x = 'sfx'; const s = 'asf publish';").length, 0);
  assert.equal(findSfCalls("fail(`scripts call sf only with --target preview`); ['sf', 'label', gate]").length, 0);
  assert.equal(findSfCalls("spawn('sf', ['status'])").length, 1);
  assert.equal(findSfCalls("const SF = 'sf';").length, 1);
  assert.equal(findSfCalls("execSync('sf promote --yes')").length, 1);
  assert.equal(findSfCalls("npm run generate && sf publish site --target preview").length, 1);
  assert.equal(findSfCalls("run(['sf', ['publish', 'site']])").length, 1);
});

test('any sf call in scripts that names a space or team names is-this-fine / tyler-team-2 (CLAUDE.md rule 9)', () => {
  const problems = [];
  const sources = scriptFiles().map((f) => ({ name: rel(f), src: f.endsWith('.sh') ? read(f) : stripJsComments(read(f)) }));
  const pkg = join(ROOT, 'package.json');
  if (existsSync(pkg)) {
    const scripts = JSON.parse(read(pkg)).scripts || {};
    for (const [k, v] of Object.entries(scripts)) sources.push({ name: `package.json scripts.${k}`, src: ` ${v}\n` });
  }
  for (const { name, src } of sources) {
    for (const call of findSfCalls(src)) {
      const why = sfCallProblem(call.text);
      if (why) problems.push(`${name}:${lineOf(src, call.index)} ${why}: ${call.text.split('\n')[0].trim().slice(0, 120)}`);
    }
    // A SPACEFAST_SPACE / SPACEFAST_TEAM set anywhere in a script applies to every later sf call it spawns.
    src.split('\n').forEach((line, i) => {
      if (!/SPACEFAST_(SPACE|TEAM)/.test(line)) return;
      const why = sfCallProblem(line + '\n');
      if (why) problems.push(`${name}:${i + 1} ${why}: ${line.trim().slice(0, 120)}`);
    });
  }
  report([...new Set(problems)]);
});

test('preview.mjs publishes a --drafts build and regenerates without drafts afterwards', { skip: !existsSync(join(TOOLS, 'preview.mjs')) && 'tools/preview.mjs not written yet (T4)' }, () => {
  const src = stripJsComments(read(join(TOOLS, 'preview.mjs')));
  assert.match(src, /--drafts/, 'preview.mjs must generate with --drafts first (PLAN.md §10.1)');
  const publishAt = src.search(/['"`]publish['"`]|sf publish/);
  assert.ok(publishAt > -1, 'preview.mjs never calls sf publish');
  // After publishing, it must regenerate without drafts, and do so even when the publish fails.
  assert.match(src, /finally\s*\{[\s\S]*generate/, 'preview.mjs must regenerate without drafts in a finally block so drafts never stay in site/');
});

test('preview publishArgs(): preview target, no git metadata, nothing that can reach another space', { skip: !existsSync(join(TOOLS, 'preview.mjs')) && 'no preview.mjs' }, async () => {
  const mod = await import(join(TOOLS, 'preview.mjs'));
  assert.equal(typeof mod.publishArgs, 'function', 'preview.mjs exports publishArgs');
  for (const opts of [{}, { dryRun: true }, { message: 'L1 integration' }]) {
    const argv = mod.publishArgs(opts);
    const label = JSON.stringify(opts);
    // The space rule every script follows, applied to the real argv.
    assert.equal(sfCallProblem(`spawn('sf', ${JSON.stringify(argv)})\n`), null, `${label}: ${argv.join(' ')}`);
    assert.deepEqual(argv.slice(0, 2), ['publish', 'site'], `${label}: publishes site/ only`);
    const t = argv.indexOf('--target');
    assert.equal(argv[t + 1], 'preview', `${label}: --target preview`);
    assert.equal(argv.filter((a) => a === '--target').length, 1, `${label}: one --target`);
    // PLAN.md §14 privacy ruling: no git author metadata on preview versions.
    const st = argv.indexOf('--source-type');
    assert.ok(st > -1 && argv[st + 1] === 'direct-upload', `${label}: --source-type direct-upload`);
    assert.ok(argv.includes('--message'), `${label}: an explicit --message replaces the commit message`);
    for (const bad of ['--git', '--git-branch', '--git-commit', '--git-ref', '--git-repository', '--space', '-T', '--team',
      '--publish-mode', '--access', '--slug', '--name', '--claim-token', '--remote', '--api-url', '--token', '--cwd', '--show-secret'])
      assert.ok(!argv.includes(bad), `${label}: must not pass ${bad}`);
    assert.equal(argv.includes('--dry-run'), !!opts.dryRun, `${label}: --dry-run only when asked`);
  }
  // The message can't carry personal data or flags.
  assert.ok(mod.safeMessage);
  for (const bad of ['someone' + '@' + 'example.com', 'x'.repeat(200), 'a\nb', 'Fix by Pat <pat>', '$(whoami)'])
    assert.throws(() => mod.safeMessage(bad), `safeMessage accepts ${JSON.stringify(bad)}`);
});

test('preview --message can never be read as a flag (so it can never smuggle --space)', { skip: !existsSync(join(TOOLS, 'preview.mjs')) && 'no preview.mjs' }, async () => {
  const mod = await import(join(TOOLS, 'preview.mjs'));
  for (const m of ['--git', '-T', '--space=other']) {
    let argv;
    try { argv = mod.publishArgs({ message: m }); } catch { continue; } // rejecting it is fine
    const i = argv.indexOf('--message');
    assert.ok(i === -1 ? argv.some((a) => a === `--message=${m}`) : !argv[i + 1].startsWith('-'), `--message ${m} could parse as a flag: ${argv.join(' ')}`);
  }
});

test('the scan covers real files (sanity: these directories exist once T1/F1 land)', () => {
  assert.ok(existsSync(SITE), 'site/ exists');
  assert.ok(walk(SITE, { exts: ['.html'] }).length > 0, 'site/ has HTML to scan');
});

// TASKS S3: /schema/* gets exactly the headers the data gets, and CORS stays limited to the public data paths.
test('_headers: /schema/* has the same CORS and CORP as /cves/*, and only public data paths allow CORS', () => {
  const blocks = [];
  for (const line of read(join(SITE, '_headers')).split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) blocks.push({ pattern: line.trim(), headers: {} });
    else { const i = line.indexOf(':'); blocks.at(-1).headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim(); }
  }
  const of = (p) => blocks.find((b) => b.pattern === p)?.headers;
  assert.ok(of('/schema/*'), 'no /schema/* block in site/_headers');
  assert.deepEqual(of('/schema/*'), of('/cves/*'), '/schema/* headers differ from /cves/*');
  assert.equal(of('/schema/*')['access-control-allow-origin'], '*');
  assert.equal(of('/schema/*')['cross-origin-resource-policy'], 'cross-origin');
  const cors = blocks.filter((b) => 'access-control-allow-origin' in b.headers).map((b) => b.pattern).sort();
  assert.deepEqual(cors, ['/cves/*', '/glossary.json', '/llms.txt', '/schema/*']);
});

// PLAN.md §14: only the reader-facing schema is published; the source schema (with testCases) and the
// glossary/reviewers/index schemas stay internal.
test('site/schema/ holds only the reader-facing record schema', { skip: !existsSync(join(SITE, 'schema')) && 'no site/schema yet (S2)' }, () => {
  const files = walk(join(SITE, 'schema')).map((f) => rel(f)).sort();
  assert.deepEqual(files, ['site/schema/cve.schema.json']);
  const served = read(join(SITE, 'schema', 'cve.schema.json'));
  assert.equal(served, read(join(ROOT, 'schema', 'cve.published.schema.json')), 'site/schema/cve.schema.json is not a verbatim copy');
  assert.notEqual(served, read(join(ROOT, 'schema', 'cve.schema.json')), 'the internal source schema was published');
  assert.ok(!/testCases/.test(served), 'the published schema mentions source-only testCases');
});
