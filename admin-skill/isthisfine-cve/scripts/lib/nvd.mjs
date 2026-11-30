// NVD API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0), read-only.
// NVD_API_KEY (optional) is sent as the `apiKey` header and never written anywhere.
// NVD's `source` fields are often email addresses: they are used only to look up the
// CNA's name and are never returned in anything that could reach data/.
import { getJson, Throttle } from './http.mjs';
import { isExploitCodeUrl } from './exploit.mjs';

export const NVD_CVES = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const NVD_SOURCES = 'https://services.nvd.nist.gov/rest/json/source/2.0';
export const NVD_PRIMARY = 'nvd@nist.gov';
export const MIN_SCORE = 7.5;
// PLAN.md §4.8's pattern, so nothing the skill suggests can fail the validator's email scan.
export const EMAIL_LIKE = /[^\s@]+@[^\s@]+\.[^\s@]+/;

let sharedThrottle = null;
/** One throttle per process: ≤ 5 requests / 30 s without a key, ≤ 50 with one. */
export function nvdThrottle(apiKey = process.env.NVD_API_KEY) {
  if (!sharedThrottle) sharedThrottle = new Throttle({ limit: apiKey ? 50 : 5, windowMs: 30_000 });
  return sharedThrottle;
}

function opts({ fetch, apiKey = process.env.NVD_API_KEY, throttle } = {}) {
  return { fetch, throttle: throttle ?? (fetch ? null : nvdThrottle(apiKey)), headers: apiKey ? { apiKey } : {} };
}

const iso = (d) => d.toISOString().replace(/Z$/, 'Z');

/** Raw `cve` object for one id, or null if NVD doesn't know it. */
export async function fetchCve(id, o = {}) {
  const res = await getJson(`${NVD_CVES}?cveId=${encodeURIComponent(id)}`, opts(o));
  return res?.vulnerabilities?.[0]?.cve ?? null;
}

/** Page through a CVE query. Returns raw `cve` objects. */
export async function queryCves(params, o = {}) {
  const out = [];
  let startIndex = 0;
  for (;;) {
    const qs = new URLSearchParams({ ...params, resultsPerPage: '2000', startIndex: String(startIndex) });
    const res = await getJson(`${NVD_CVES}?${qs}`, opts(o));
    if (!res) break;
    for (const v of res.vulnerabilities ?? []) out.push(v.cve);
    startIndex += res.resultsPerPage ?? 0;
    if (!res.resultsPerPage || startIndex >= (res.totalResults ?? 0)) break;
  }
  return out;
}

/** CVEs published in the last `days` days with HIGH or CRITICAL severity (v3 and v4), deduplicated. */
export async function fetchRecentSevere({ days = 7, now = new Date(), ...o } = {}) {
  const start = new Date(now.getTime() - days * 86_400_000);
  const base = { pubStartDate: iso(start), pubEndDate: iso(now) };
  const byId = new Map();
  for (const sev of [['cvssV3Severity', 'HIGH'], ['cvssV3Severity', 'CRITICAL'], ['cvssV4Severity', 'HIGH'], ['cvssV4Severity', 'CRITICAL']]) {
    for (const cve of await queryCves({ ...base, [sev[0]]: sev[1] }, o)) byId.set(cve.id, cve);
  }
  return [...byId.values()];
}

/** CVEs added to CISA KEV in the last `days` days, with NVD metrics. */
export async function fetchRecentKev({ days = 30, now = new Date(), ...o } = {}) {
  const start = new Date(now.getTime() - days * 86_400_000);
  return queryCves({ kevStartDate: iso(start), kevEndDate: iso(now) }, o);
}

/** The organisation name for an NVD source identifier (email or UUID). Only the name is returned. */
export async function fetchSourceName(sourceIdentifier, o = {}) {
  if (!sourceIdentifier) return null;
  const res = await getJson(`${NVD_SOURCES}?sourceIdentifier=${encodeURIComponent(sourceIdentifier)}`, opts(o));
  const name = res?.sources?.[0]?.name;
  return typeof name === 'string' && !name.includes('@') ? name : null;
}

const SCORE_KEYS = { '3.1': 'cvssMetricV31', '4.0': 'cvssMetricV40' };

/**
 * The official score (PLAN.md §1.3): NVD's v3.1, else NVD's v4.0, else the CNA's v3.1, else the CNA's v4.0.
 * Returns { version, baseScore, vector, source: 'nvd'|'cna', sourceIdentifier, severity } or null.
 * `sourceIdentifier` is for fetchSourceName() only; never store it.
 */
export function pickOfficialScore(metrics = {}) {
  const all = (ver) =>
    (metrics[SCORE_KEYS[ver]] ?? []).map((m) => ({
      version: ver,
      baseScore: m.cvssData?.baseScore,
      vector: m.cvssData?.vectorString,
      severity: m.cvssData?.baseSeverity ?? null,
      isNvd: m.source === NVD_PRIMARY || m.type === 'Primary',
      sourceIdentifier: m.source,
    }));
  const pick = (ver, nvd) => all(ver).find((m) => m.isNvd === nvd && typeof m.baseScore === 'number');
  const hit = pick('3.1', true) ?? pick('4.0', true) ?? pick('3.1', false) ?? pick('4.0', false);
  if (!hit) return null;
  const { isNvd, ...rest } = hit;
  return { ...rest, source: isNvd ? 'nvd' : 'cna' };
}

/** Every score NVD lists, for showing the admin (sources reduced to "NVD" or "CNA"). */
export function allScores(metrics = {}) {
  const out = [];
  for (const [key, list] of Object.entries(metrics)) {
    if (!/^cvssMetricV\d+$/.test(key)) continue;
    for (const m of list) out.push({ metric: key, version: m.cvssData?.version, baseScore: m.cvssData?.baseScore, vector: m.cvssData?.vectorString, from: m.source === NVD_PRIMARY || m.type === 'Primary' ? 'NVD' : 'CNA' });
  }
  return out;
}

function cweList(weaknesses = []) {
  const vals = (w) => (w.description ?? []).map((d) => d.value).filter((v) => /^(CWE-\d+|NVD-CWE-Other|NVD-CWE-noinfo)$/.test(v));
  const primary = weaknesses.filter((w) => w.source === NVD_PRIMARY || w.type === 'Primary').flatMap(vals);
  const list = primary.length ? primary : weaknesses.flatMap(vals);
  return [...new Set(list)];
}

const NO_START = new Set(['', '0', '*', '-', 'n/a', 'unspecified']);

/** A CVE 5 `versions[]` entry as text: "≥ 8.5p1 ≤ 9.7p1", "< 1.3.2", or an exact version. */
export function cveVersionRange(v) {
  const end = v.lessThan ? ['<', v.lessThan] : v.lessThanOrEqual ? ['≤', v.lessThanOrEqual] : null;
  const start = String(v.version ?? '').trim();
  if (!end) return NO_START.has(start.toLowerCase()) ? null : start;
  if (end[1] === '*') return NO_START.has(start.toLowerCase()) ? null : `≥ ${start}`;
  const from = !NO_START.has(start.toLowerCase()) && start !== end[1] ? `≥ ${start} ` : '';
  return `${from}${end[0]} ${end[1]}`;
}

/** Affected-product hints from the CNA's `affected` block and NVD's CPE configurations. The admin confirms these. */
export function affectedHints(cve) {
  const hints = [];
  for (const a of cve.affected ?? []) {
    for (const d of a.affectedData ?? []) {
      const versions = (d.versions ?? []).filter((v) => v.status === 'affected').map(cveVersionRange).filter(Boolean);
      const fixed = (d.versions ?? []).filter((v) => v.status === 'unaffected' && v.version && v.version !== '0').map((v) => v.version);
      hints.push({ from: 'CNA', vendor: d.vendor ?? null, product: d.product ?? d.packageName ?? null, versions: versions.join(', ') || null, fixedHints: fixed });
    }
  }
  for (const conf of cve.configurations ?? []) {
    for (const node of conf.nodes ?? []) {
      for (const m of node.cpeMatch ?? []) {
        if (!m.vulnerable) continue;
        const [, , , vendor, product, version] = String(m.criteria).split(':');
        const range = [
          m.versionStartIncluding && `≥ ${m.versionStartIncluding}`,
          m.versionStartExcluding && `> ${m.versionStartExcluding}`,
          m.versionEndExcluding && `< ${m.versionEndExcluding}`,
          m.versionEndIncluding && `≤ ${m.versionEndIncluding}`,
        ].filter(Boolean);
        hints.push({ from: 'NVD CPE', vendor, product, versions: range.join(' ') || (version && version !== '*' && version !== '-' ? version : null), fixedHints: m.versionEndExcluding ? [m.versionEndExcluding] : [] });
      }
    }
  }
  const seen = new Set();
  return hints.filter((h) => {
    const k = JSON.stringify(h);
    return !seen.has(k) && seen.add(k);
  });
}

/** Normalise a raw NVD `cve` into what the skill shows and pre-fills. No email-bearing fields survive. */
export function normalizeCve(cve) {
  if (!cve) return null;
  const en = (cve.descriptions ?? []).find((d) => d.lang === 'en')?.value ?? '';
  const score = pickOfficialScore(cve.metrics);
  // NVD repeats a URL once per source; merge those into one entry with the union of tags.
  const byUrl = new Map();
  for (const r of cve.references ?? []) {
    if (!/^https:\/\//.test(r.url ?? '')) continue;
    const prev = byUrl.get(r.url);
    byUrl.set(r.url, { url: r.url, tags: [...new Set([...(prev?.tags ?? []), ...(r.tags ?? [])])] });
  }
  const refs = [...byUrl.values()];
  // Mailing-list archive URLs often embed a list address; data/ must hold no email-like strings.
  const noEmail = refs.filter((r) => !EMAIL_LIKE.test(r.url));
  // Owner rule: never link to exploit code. The validator's exploit-link rule decides (exploit.mjs).
  const references = noEmail.filter((r) => !isExploitCodeUrl(r.url));
  return {
    id: cve.id,
    vulnStatus: cve.vulnStatus ?? null,
    rejected: cve.vulnStatus === 'Rejected',
    publishedAt: (cve.published ?? '').slice(0, 10) || null,
    lastModified: cve.lastModified ?? null,
    description: en.trim(),
    score,
    scores: allScores(cve.metrics),
    cwe: cweList(cve.weaknesses),
    references,
    dropped: { emailLike: refs.length - noEmail.length, exploitCode: noEmail.length - references.length },
    affectedHints: affectedHints(cve),
    kev: cve.cisaExploitAdd ? { dateAdded: cve.cisaExploitAdd, name: cve.cisaVulnerabilityName ?? null } : null,
  };
}

/** Can this CVE be listed? PLAN.md §1.3, §8.3: official score ≥ 7.5, not rejected, no override. */
export function eligibility(norm) {
  if (!norm) return { eligible: false, reason: 'NVD has no record of this CVE id.' };
  if (norm.rejected) return { eligible: false, reason: 'The CVE is rejected in NVD.' };
  if (!norm.score) {
    const v30 = norm.scores.find((s) => s.version === '3.0');
    return {
      eligible: false,
      reason: v30
        ? `Only a CVSS v3.0 score (${v30.baseScore}) is available. The schema accepts v3.1 or v4.0 official scores, so ask the site owner before going further.`
        : 'Neither NVD nor the CNA has published a CVSS v3.1 or v4.0 score yet.',
    };
  }
  if (norm.score.baseScore < MIN_SCORE) {
    return { eligible: false, reason: `The official base score is ${norm.score.baseScore} (CVSS ${norm.score.version}, from ${norm.score.source === 'nvd' ? 'NVD' : 'the CNA'}), below the site's 7.5 cutoff. There is no override.` };
  }
  return { eligible: true, reason: null };
}
