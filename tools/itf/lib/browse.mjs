// "Browse recent severe CVEs" (PLAN.md §8.2): KEV additions from the last 30 days plus NVD CVEs
// published in the last 7 days scoring ≥ 7.5. Rejected and already-listed CVEs are dropped.
// Sorted KEV first, then by EPSS percentile (fetched only to sort, never stored), then score.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fetchRecentKev, fetchRecentSevere, normalizeCve, eligibility } from './nvd.mjs';
import { fetchEpss } from './epss.mjs';
import { CONFIG_DIR } from './repo.mjs';

export const PAGE_SIZE = 20;
const CACHE_FILE = join(CONFIG_DIR, 'cache', 'browse.json');
const CACHE_TTL_MS = 60 * 60 * 1000;

export function blurb(text, max = 140) {
  const s = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (s.length <= max) return s;
  const cut = s.slice(0, max - 1);
  const sp = cut.lastIndexOf(' ');
  return `${(sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s.,;:]+$/, '')}…`;
}

const tidy = (s) => String(s ?? '').replace(/_/g, ' ').replace(/\s+/g, ' ').trim();

export function vendorProduct(norm) {
  const h = norm.affectedHints.find((x) => x.vendor || x.product);
  if (h) return [tidy(h.vendor), tidy(h.product)].filter(Boolean).join(' / ');
  return norm.kev?.name ? tidy(norm.kev.name.replace(/\s+(Vulnerability|Vulnerabilities)$/i, '')) : 'unknown';
}

/** Sort rows: KEV first, then EPSS percentile (desc), then score (desc), then id. */
export function sortRows(rows, epss) {
  const pct = (id) => epss.get(id)?.percentile ?? -1;
  return [...rows].sort((a, b) => Number(b.kev) - Number(a.kev) || pct(b.id) - pct(a.id) || b.score - a.score || (a.id < b.id ? -1 : 1));
}

/** Fetch, filter and sort. Returns rows without any EPSS values in them. */
export async function collect({ days = 7, kevDays = 30, now = new Date(), onSite = new Set(), fetch } = {}) {
  const kevRaw = await fetchRecentKev({ days: kevDays, now, fetch });
  const severeRaw = await fetchRecentSevere({ days, now, fetch });
  const byId = new Map();
  for (const cve of [...kevRaw, ...severeRaw]) byId.set(cve.id, cve);
  const kevIds = new Set(kevRaw.map((c) => c.id));
  const rows = [];
  for (const cve of byId.values()) {
    const norm = normalizeCve(cve);
    if (onSite.has(norm.id) || !eligibility(norm).eligible) continue;
    rows.push({
      id: norm.id,
      vendorProduct: vendorProduct(norm),
      score: norm.score.baseScore,
      cvss: norm.score.version,
      scoreFrom: norm.score.source === 'nvd' ? 'NVD' : 'CNA',
      kev: kevIds.has(norm.id) || Boolean(norm.kev),
      published: norm.publishedAt,
      blurb: blurb(norm.description),
    });
  }
  const epss = await fetchEpss(rows.map((r) => r.id), { fetch });
  return sortRows(rows, epss);
}

export function filterRows(rows, keyword) {
  if (!keyword) return rows;
  const k = keyword.toLowerCase();
  return rows.filter((r) => `${r.id} ${r.vendorProduct} ${r.blurb}`.toLowerCase().includes(k));
}

export function pageOf(rows, page = 1, size = PAGE_SIZE) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(Math.max(1, page), pages);
  return { page: p, pages, total: rows.length, rows: rows.slice((p - 1) * size, p * size) };
}

/** collect() with a one-hour local cache so "more" pages don't refetch. The cache holds no EPSS values. */
export async function browse({ days = 7, kevDays = 30, keyword = null, page = 1, refresh = false, onSite = new Set(), now = new Date(), fetch } = {}) {
  const key = JSON.stringify({ days, kevDays });
  let rows = null;
  if (!refresh && existsSync(CACHE_FILE)) {
    try {
      const c = JSON.parse(readFileSync(CACHE_FILE, 'utf8'));
      if (c.key === key && now.getTime() - Date.parse(c.fetchedAt) < CACHE_TTL_MS) rows = c.rows;
    } catch {
      rows = null;
    }
  }
  if (!rows) {
    rows = await collect({ days, kevDays, now, onSite, fetch });
    mkdirSync(join(CONFIG_DIR, 'cache'), { recursive: true });
    writeFileSync(CACHE_FILE, `${JSON.stringify({ key, fetchedAt: now.toISOString(), rows }, null, 2)}\n`);
  }
  return pageOf(filterRows(rows.filter((r) => !onSite.has(r.id)), keyword), page);
}
