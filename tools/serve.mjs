#!/usr/bin/env node
// `npm run serve`: a zero-dependency static server for site/ that emulates Spacefast's
// production behaviour closely enough for the e2e suite (PLAN.md §9, §10.2):
//   - response headers from site/_headers (and `headers` in site/sf.jsonc, if present):
//     every matching block applies, removals (`!Name`) before sets, repeats comma-joined
//   - folders serve index.html; /dir → 308 /dir/; clean URLs: /page.html and /page/ → 308 /page
//   - /dir/index.html and /dir/index → 308 /dir/
//   - _headers, _redirects, sf.jsonc and dotfiles are never served (404)
//   - misses get the nearest 404.html (walking up), else a plain 404
//   - only GET and HEAD; anything else on an existing path is 405 with Allow
//   - --preview adds X-Robots-Tag: noindex, as preview hosts do
//   - --drafts serves a temporary copy of site/ generated with drafts (site/ itself is never touched)
//
//   node tools/serve.mjs [--port 8787] [--host 127.0.0.1] [--root site] [--preview] [--drafts] [--quiet]

import { createServer as createHttpServer } from 'node:http';
import { buildSiteCopy } from './e2e-site.mjs';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { readFile } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, SITE } from './lib/fsutil.mjs';

export const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.webmanifest': 'application/manifest+json',
  '.pdf': 'application/pdf',
};

// Private files Spacefast never serves: the routing files and all eight project-config names
// (docs /config-file "File names and discovery order"; the .sf/ ones are covered by the dotfile rule).
export const NEVER_SERVED = new Set(['_headers', '_redirects', 'spacefast.config.ts', 'sf.jsonc', 'spacefast.jsonc', 'spacefast.json', 'sf.json']);

// ---------------------------------------------------------------- header rules

/** Parse a Netlify-style _headers file into [{ pattern, ops: [{ name, value } | { name, remove: true }] }]. */
export function parseHeadersFile(text) {
  const blocks = [];
  let cur = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    if (!/^\s/.test(rawLine)) {
      cur = { pattern: rawLine.trim(), ops: [] };
      blocks.push(cur);
      continue;
    }
    if (!cur) continue;
    const line = rawLine.trim();
    if (line.startsWith('!')) {
      cur.ops.push({ name: line.slice(1).trim(), remove: true });
      continue;
    }
    const i = line.indexOf(':');
    if (i > 0) cur.ops.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() });
  }
  return blocks;
}

/** `headers` rules from sf.jsonc (comments stripped), in the same shape. */
export function parseSfJsoncHeaders(text) {
  const stripped = text.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str ?? '').replace(/,(\s*[}\]])/g, '$1');
  const cfg = JSON.parse(stripped);
  return (cfg.headers ?? []).map((h) => ({
    pattern: h.source,
    ops: h.headers.map((o) => (o.remove ? { name: o.key, remove: true } : { name: o.key, value: o.value })),
  }));
}

/** Spacefast pattern grammar: `*` splat ending a segment, `:name` one segment. Matches the raw pathname. */
export function matchPattern(pattern, pathname) {
  if (/^https?:\/\//.test(pattern)) pattern = new URL(pattern).pathname;
  const esc = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  let re = '';
  for (const part of pattern.split(/(\*|:[A-Za-z_][A-Za-z0-9_]*)/)) {
    if (part === '*') re += '.*';
    else if (/^:[A-Za-z_]/.test(part)) re += '[^/]+';
    else re += esc(part);
  }
  return new RegExp(`^${re}$`).test(pathname);
}

/** Headers for a request path: _headers rules first win over sf.jsonc for the same name. */
export function headersFor(pathname, { fileBlocks = [], configBlocks = [] } = {}) {
  const apply = (blocks) => {
    const out = new Map();
    for (const b of blocks) {
      if (!matchPattern(b.pattern, pathname)) continue;
      for (const op of b.ops) if (op.remove) out.set(op.name.toLowerCase(), { name: op.name, remove: true });
      for (const op of b.ops) {
        if (op.remove) continue;
        const k = op.name.toLowerCase();
        const prev = out.get(k);
        out.set(k, { name: op.name, value: prev && !prev.remove ? `${prev.value}, ${op.value}` : op.value });
      }
    }
    return out;
  };
  const merged = apply(configBlocks);
  for (const [k, v] of apply(fileBlocks)) merged.set(k, v);
  return [...merged.values()].filter((h) => !h.remove).map((h) => [h.name, h.value]);
}

export function loadRules(root) {
  const fileBlocks = existsSync(join(root, '_headers')) ? parseHeadersFile(readFileSync(join(root, '_headers'), 'utf8')) : [];
  const configBlocks = existsSync(join(root, 'sf.jsonc')) ? parseSfJsoncHeaders(readFileSync(join(root, 'sf.jsonc'), 'utf8')) : [];
  return { fileBlocks, configBlocks };
}

// ---------------------------------------------------------------- routing

// Production paths are case-sensitive; macOS and Windows disks usually aren't. A file only counts
// if its on-disk spelling matches the request exactly, so /SF.JSONC or /Learn/ 404 locally too.
function isFile(p) {
  try {
    if (!statSync(p).isFile()) return false;
    // realpathSync (JS) keeps the request's spelling while resolving symlinks; .native returns the disk's.
    return realpathSync.native(p) === realpathSync(p);
  } catch {
    return false;
  }
}

/**
 * Resolve a pathname against root. Returns one of:
 *   { file }                 serve this file with 200
 *   { redirect }             308 to this path (query appended by the caller)
 *   { notFound, file? }      404, with the nearest 404.html if there is one
 */
export function route(root, pathname) {
  let p;
  try {
    p = decodeURIComponent(pathname);
  } catch {
    return notFound(root, '/');
  }
  if (!p.startsWith('/') || p.includes('\0')) return notFound(root, '/');
  const segments = p.split('/');
  if (segments.some((s) => s === '..' || (s.startsWith('.') && s.length > 0)) || NEVER_SERVED.has((segments[1] ?? '').toLowerCase())) return notFound(root, p);
  const abs = resolve(root, `.${p}`);
  if (abs !== resolve(root) && !abs.startsWith(resolve(root) + sep)) return notFound(root, '/');

  if (p.endsWith('/')) {
    if (isFile(join(abs, 'index.html'))) return { file: join(abs, 'index.html') };
    const flat = abs.replace(/[/\\]+$/, '');
    if (p !== '/' && isFile(`${flat}.html`)) return { redirect: p.replace(/\/+$/, '') };
    return notFound(root, p);
  }
  // /dir/index.html and /dir/index → /dir/
  const idx = p.match(/^(.*\/)index(\.html)?$/);
  if (idx && isFile(join(root, idx[1], 'index.html'))) return { redirect: idx[1] };
  // clean URLs: /page.html → /page
  if (p.endsWith('.html') && isFile(abs) && !p.endsWith('/404.html') && p !== '/404.html') return { redirect: p.slice(0, -5) };
  if (isFile(abs)) return { file: abs };
  if (isFile(join(abs, 'index.html'))) return { redirect: `${p}/` };
  if (isFile(`${abs}.html`)) return { file: `${abs}.html` };
  return notFound(root, p);
}

function notFound(root, p) {
  let dir = p.endsWith('/') ? p : p.slice(0, p.lastIndexOf('/') + 1);
  while (dir) {
    const candidate = resolve(root, `.${dir}`, '404.html');
    if (candidate.startsWith(resolve(root)) && isFile(candidate)) return { notFound: true, file: candidate };
    if (dir === '/') break;
    dir = dir.slice(0, dir.slice(0, -1).lastIndexOf('/') + 1);
  }
  return { notFound: true };
}

// ---------------------------------------------------------------- server

export function createServer({ root = SITE, preview = false, quiet = true } = {}) {
  root = resolve(root);
  return createHttpServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const rules = loadRules(root); // re-read each request so edits show up without a restart
    const extra = headersFor(url.pathname, rules);
    const send = (status, headers, body) => {
      for (const [k, v] of extra) res.setHeader(k, v);
      if (preview) res.setHeader('X-Robots-Tag', 'noindex');
      for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
      res.writeHead(status);
      res.end(req.method === 'HEAD' ? undefined : body);
      if (!quiet) console.log(`${status} ${req.method} ${url.pathname}${url.search}`);
    };
    const r = route(root, url.pathname);
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (r.redirect) return send(308, { Location: r.redirect + url.search }, '');
      if (r.file && !r.notFound) return send(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' }, 'Method Not Allowed\n');
      return send(404, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Not Found\n');
    }
    if (r.redirect) return send(308, { Location: r.redirect + url.search, 'Content-Type': 'text/plain; charset=utf-8' }, `Redirecting to ${r.redirect}\n`);
    if (r.file) {
      try {
        const body = await readFile(r.file);
        const type = MIME[extname(r.file).toLowerCase()] ?? 'application/octet-stream';
        return send(r.notFound ? 404 : 200, { 'Content-Type': type, 'Content-Length': body.length, 'Cache-Control': 'no-cache' }, body);
      } catch {
        return send(500, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Internal Server Error\n');
      }
    }
    const body = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Page not found</title><h1>Page not found</h1><p>${url.pathname.replace(/[&<>"]/g, '')}</p><p><a href="/">Home</a></p></html>\n`;
    return send(404, { 'Content-Type': 'text/html; charset=utf-8' }, body);
  });
}

/** A temporary drafts build (tools/e2e-site.mjs) of site/. The copy is removed on exit. */
function draftCopy() {
  let dir;
  try {
    dir = buildSiteCopy(mkdtempSync(join(tmpdir(), 'itf-serve-drafts-')), { drafts: true });
  } catch (err) {
    console.error(`serve --drafts: ${err.message}`);
    process.exit(1);
  }
  process.on('exit', () => rmSync(dir, { recursive: true, force: true }));
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => process.exit(0));
  return dir;
}

async function main() {
  const args = process.argv.slice(2);
  const opt = (name, fallback) => {
    const i = args.indexOf(name);
    return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
  };
  const port = Number(opt('--port', process.env.PORT || 8787));
  const host = opt('--host', '127.0.0.1');
  let root = resolve(opt('--root', SITE));
  if (args.includes('--drafts')) root = draftCopy();
  const server = createServer({ root, preview: args.includes('--preview'), quiet: args.includes('--quiet') });
  server.listen(port, host, () => {
    console.log(`serving ${root} at http://${host}:${port}/ with production headers${args.includes('--preview') ? ' (preview: noindex)' : ''}${args.includes('--drafts') ? ' (drafts included, temporary copy)' : ''}`);
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) await main();
