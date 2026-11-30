// /sitemap.xml (PLAN.md §6). URLs use the canonical origin and the folder (trailing slash) form,
// which is how Spacefast serves dir/index.html.
import { escapeXml as x } from '../lib/html.mjs';
import { absolute } from '../lib/derive.mjs';

/** entries: [{ path, lastmod? }] with root-relative paths. Sorted by path for stable output. */
export function sitemap(entries) {
  const seen = new Set();
  const rows = entries
    .filter((e) => !seen.has(e.path) && seen.add(e.path))
    .sort((a, b) => (a.path === '/' ? -1 : b.path === '/' ? 1 : a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((e) => `  <url><loc>${x(absolute(e.path))}</loc>${e.lastmod ? `<lastmod>${x(e.lastmod)}</lastmod>` : ''}</url>`);
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${rows.join('\n')}
</urlset>
`;
}
