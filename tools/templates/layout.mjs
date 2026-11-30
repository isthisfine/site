// The page shell for generated pages. The header and footer are read from frontend's canonical
// shell in site/index.html at generate time, so generated pages can't drift from it (check.mjs's
// shell gate polices the hand-written pages). The head follows content's rules (CSP meta fallback,
// PLAN.md §10.2).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { html, raw } from '../lib/html.mjs';
import { absolute } from '../lib/derive.mjs';
import { SITE } from '../lib/fsutil.mjs';

export const SITE_NAME = 'Is this fine?';

// PLAN.md §2.4 without frame-ancestors (a meta tag can't set it; site/_headers sends it).
export const CSP_META =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'";

const ICON = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%94%A5%3C/text%3E%3C/svg%3E";

// Nav keys → hrefs in the canonical header. shell.js also marks the CVE section at runtime.
const NAV_HREF = { cves: '/#cves', learn: '/learn/', agents: '/agents/' };

export const SHELL_SOURCE = join(SITE, 'index.html');
const SKIP_LINK = '<a class="skip-link"';

/** The canonical header (skip link through </header>) and footer blocks of an HTML page, or null. */
export function shellBlocks(text) {
  const h0 = text.indexOf(SKIP_LINK);
  const h1 = text.indexOf('</header>', h0);
  const f0 = text.indexOf('<footer class="site-footer">');
  const f1 = text.indexOf('</footer>', f0);
  return {
    header: h0 >= 0 && h1 > h0 ? text.slice(h0, h1 + '</header>'.length) : null,
    footer: f0 >= 0 && f1 > f0 ? text.slice(f0, f1 + '</footer>'.length) : null,
  };
}

let shellCache = null;
function shell() {
  if (!shellCache) {
    const blocks = shellBlocks(readFileSync(SHELL_SOURCE, 'utf8'));
    if (!blocks.header || !blocks.footer) throw new Error('layout: site/index.html has no canonical header/footer shell');
    if (/aria-current/.test(blocks.header)) throw new Error('layout: the canonical header in site/index.html must not mark a current page');
    shellCache = blocks;
  }
  return shellCache;
}

/** current: a nav key for that section's own page (aria-current="page"), or `${key}-item` for a page inside it ("true"). */
export function header(current) {
  let out = shell().header;
  const key = current?.replace(/-item$/, '');
  if (key && NAV_HREF[key]) {
    const value = current.endsWith('-item') ? 'true' : 'page';
    const tag = `<a href="${NAV_HREF[key]}">`;
    if (!out.includes(tag)) throw new Error(`layout: no ${tag} in the canonical header`);
    out = out.replace(tag, `<a href="${NAV_HREF[key]}" aria-current="${value}">`);
  }
  return raw(out);
}

export function footer() {
  return raw(shell().footer);
}

/** "Topic · Is this fine?" (SEO skill: topic first, brand last). */
export const pageTitle = (topic) => `${topic} · ${SITE_NAME}`;

/**
 * A full page.
 * opts: { title (full <title>), description, path, noindex, ogType, nav, feed: { href, title }, modules: [src], mainAttrs, body }
 */
export function page({ title, description, path, noindex = false, ogType = 'website', nav = null, feed = null, modules = [], mainAttrs = {}, body }) {
  const url = absolute(path);
  const attrs = Object.entries({ id: 'main', class: 'wrap page', ...mainAttrs })
    .filter(([, v]) => v !== null && v !== undefined && v !== false)
    .map(([k, v]) => html` ${k}="${v}"`);
  const scripts = [...modules, '/assets/js/shell.js'].filter((m, i, a) => a.indexOf(m) === i);
  return `${html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${CSP_META}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
${noindex ? raw('<meta name="robots" content="noindex">\n') : ''}<link rel="canonical" href="${url}">
<meta property="og:type" content="${ogType}">
<meta property="og:site_name" content="${SITE_NAME}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:url" content="${url}">
<meta name="color-scheme" content="light">
<link rel="icon" href="${raw(ICON)}">
<link rel="alternate" type="application/atom+xml" title="${feed?.title ?? `${SITE_NAME} updates`}" href="${feed?.href ?? '/feed.xml'}">
<link rel="stylesheet" href="/assets/css/site.css">
<script src="/assets/js/theme.js"></script>
${scripts.map((m) => html`<script type="module" src="${m}"></script>
`)}</head>
<body>
${header(nav)}

<main${attrs}>
${body}
</main>

${footer()}
</body>
</html>`}\n`;
}
