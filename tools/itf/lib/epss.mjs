// FIRST EPSS, read-only. Used only to sort the browse list. EPSS values are never stored
// (PLAN.md §4.2): records carry `epssUrl`, a link, instead.
import { getJson } from './http.mjs';

export const EPSS_API = 'https://api.first.org/data/v1/epss';
export const epssUrl = (id) => `${EPSS_API}?cve=${id}`;

/** Map(id → { epss, percentile }) as numbers. Batches of 50 ids per request. */
export async function fetchEpss(ids, { fetch } = {}) {
  const out = new Map();
  const unique = [...new Set(ids)];
  for (let i = 0; i < unique.length; i += 50) {
    const batch = unique.slice(i, i + 50);
    const res = await getJson(`${EPSS_API}?cve=${batch.join(',')}`, { fetch });
    for (const row of res?.data ?? []) out.set(row.cve, { epss: Number(row.epss), percentile: Number(row.percentile) });
  }
  return out;
}
