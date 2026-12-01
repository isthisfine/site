// CISA Known Exploited Vulnerabilities catalog, read-only.
import { getJson } from './http.mjs';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/** { catalogVersion, dateReleased, byId: Map(cveID → entry) } */
export async function fetchKevCatalog({ fetch } = {}) {
  const cat = await getJson(KEV_URL, { fetch, timeoutMs: 60_000 });
  if (!cat?.vulnerabilities) throw new Error('KEV catalog response had no vulnerabilities array');
  return { catalogVersion: cat.catalogVersion ?? null, dateReleased: cat.dateReleased ?? null, byId: new Map(cat.vulnerabilities.map((v) => [v.cveID, v])) };
}

export const today = (now = new Date()) => now.toISOString().slice(0, 10);

/** The record's `kev` block (PLAN.md §4.1) for an id, checked today. */
export function kevBlock(catalog, id, now = new Date()) {
  const hit = catalog.byId.get(id);
  return { listed: Boolean(hit), dateAdded: hit?.dateAdded ?? null, checkedAt: today(now) };
}

/** Entries added in the last `days` days, newest first. */
export function recentKev(catalog, { days = 30, now = new Date() } = {}) {
  const cutoff = today(new Date(now.getTime() - days * 86_400_000));
  return [...catalog.byId.values()].filter((v) => v.dateAdded >= cutoff).sort((a, b) => (a.dateAdded < b.dateAdded ? 1 : a.dateAdded > b.dateAdded ? -1 : a.cveID < b.cveID ? -1 : 1));
}
