// Turning official facts into a draft record skeleton. The skill pre-fills only what NVD and CISA
// say; every judgment field is left for the user's judgment (PLAN.md §8.4). Nothing here invents facts.
import { epssUrl } from './epss.mjs';
import { exploitRuleUnavailable } from './exploit.mjs';

/** Canonical top-level key order (schema/cve.schema.json `properties`), so saved files diff cleanly. */
export const KEY_ORDER = [
  'schemaVersion', 'id', 'status', 'tradeName', 'aliases', 'title', 'summary', 'affected', 'official', 'kev', 'epssUrl',
  'assessment', 'detection', 'questions', 'verdictRules', 'remediation', 'agentPrompt', 'references', 'history', 'fun', 'testCases',
];

export function orderKeys(record) {
  const out = {};
  for (const k of KEY_ORDER) if (k in record) out[k] = record[k];
  for (const k of Object.keys(record)) if (!(k in out) && !k.startsWith('_')) out[k] = record[k];
  return out;
}

export const TODO = 'TODO';

/** A reference kind for an NVD reference, from its tags. The user can change it. */
export function referenceKind(ref) {
  const t = (ref.tags ?? []).map((x) => x.toLowerCase());
  if (/cisa\.gov/.test(ref.url)) return 'cisa';
  if (t.includes('vendor advisory')) return 'vendor';
  if (t.includes('third party advisory') && /(debian|ubuntu|redhat|suse|alpinelinux|fedora|gentoo|archlinux)/.test(ref.url)) return 'distro';
  if (t.includes('exploit') || t.includes('technical description')) return 'research';
  if (t.includes('press/media coverage')) return 'news';
  return 'other';
}

/** A slug id for a reference, unique within `taken`. */
export function referenceId(url, taken) {
  let host = 'ref';
  try {
    host = new URL(url).hostname.replace(/^www\./, '').split('.').slice(-2, -1)[0] || 'ref';
  } catch {
    /* keep "ref" */
  }
  const base = host.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'ref';
  let id = base;
  for (let n = 2; taken.has(id); n++) id = `${base}-${n}`;
  taken.add(id);
  return id;
}

/** Things the user should know are thin or missing in the official record (PLAN.md §8.4). */
export function thinSpots(norm, kev) {
  const out = [];
  if (norm.description.length < 160) out.push(`The official description is short (${norm.description.length} characters).`);
  if (!norm.cwe.length || norm.cwe.every((c) => c.startsWith('NVD-CWE'))) out.push('No specific CWE is assigned.');
  if (norm.score?.source === 'cna') out.push('NVD has not scored this yet; the official score is the CNA’s.');
  if (!norm.references.some((r) => referenceKind(r) === 'vendor')) out.push('No reference is tagged as a vendor advisory.');
  if (!norm.affectedHints.length) out.push('Neither NVD nor the CNA lists affected products or versions.');
  if (norm.vulnStatus && !['Analyzed', 'Modified'].includes(norm.vulnStatus)) out.push(`NVD status is "${norm.vulnStatus}", so analysis may be incomplete.`);
  if (norm.dropped?.exploitCode) out.push(`${norm.dropped.exploitCode} NVD reference(s) were left out under the site's exploit-link rule (no exploit code; on code hosts only security advisories, and commit/PR/issue links only from reviewed repos; never release pages or files). For fixes, cite the vendor's advisory or release notes page. If a public PoC matters, cite a write-up that reports it exists.`);
  const ruleProblem = exploitRuleUnavailable();
  if (ruleProblem) out.push(`Every NVD reference was left out: ${ruleProblem}. Add references by hand and run validate.`);
  if (kev?.listed) out.push('It is on CISA KEV, so assessment.exploitMaturity must be "exploited-in-the-wild".');
  return out;
}

/**
 * The work file for an interview: { record, suggestions, thin }.
 * `record` holds official facts (to confirm) and TODO placeholders for the user's judgment.
 * `suggestions` holds NVD references and affected-product hints for the user to accept or drop.
 */
export function scaffold(norm, { kev, cnaName = null }) {
  const s = norm.score;
  const taken = new Set(['nvd']);
  const references = [{ id: 'nvd', kind: 'nvd', title: `NVD ${norm.id}`, url: `https://nvd.nist.gov/vuln/detail/${norm.id}` }];
  if (kev?.listed) {
    taken.add('cisa-kev');
    references.push({ id: 'cisa-kev', kind: 'cisa', title: `CISA KEV: ${norm.id}`, url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${norm.id}` });
  }
  const suggestedRefs = norm.references
    .filter((r) => !references.some((x) => x.url === r.url))
    .map((r) => ({ id: referenceId(r.url, taken), kind: referenceKind(r), title: TODO, url: r.url, nvdTags: r.tags }));
  const record = {
    schemaVersion: 1,
    id: norm.id,
    status: 'draft',
    title: TODO,
    summary: TODO,
    affected: [{ vendor: TODO, product: TODO, versions: TODO, fixedIn: [] }],
    official: {
      cvss: { version: s.version, baseScore: s.baseScore, vector: s.vector, source: s.source, sourceName: s.source === 'nvd' ? 'NVD' : cnaName ?? TODO },
      cwe: norm.cwe,
      publishedAt: norm.publishedAt,
      description: norm.description,
    },
    kev,
    epssUrl: epssUrl(norm.id),
    assessment: {
      headline: TODO,
      reality: TODO,
      takeaway: TODO,
      impact: [],
      access: TODO,
      userInteraction: null,
      timeToExploit: { bucket: TODO, explanation: TODO },
      exploitMaturity: kev?.listed ? 'exploited-in-the-wild' : TODO,
    },
    detection: [],
    questions: [],
    verdictRules: [],
    remediation: { updates: [], mitigations: [] },
    agentPrompt: { lookFor: [] },
    references,
    history: [],
    testCases: [],
  };
  return { record, suggestions: { references: suggestedRefs, affected: norm.affectedHints, scores: norm.scores }, thin: thinSpots(norm, kev) };
}

/** Paths in a record that still hold the TODO placeholder or an empty required list. */
export function todos(record, path = '') {
  const out = [];
  if (record === TODO) return [path || '/'];
  if (Array.isArray(record)) record.forEach((v, i) => out.push(...todos(v, `${path}/${i}`)));
  else if (record && typeof record === 'object') for (const [k, v] of Object.entries(record)) out.push(...todos(v, `${path}/${k}`));
  return out;
}
