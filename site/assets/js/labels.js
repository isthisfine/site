// Display labels and Learn links for every fixed value in PLAN.md §4.3, plus
// verdicts, history actions and Lame Name labels. One source for the whole UI.
// Pure data: safe to import from Node tests.

export const LEARN = Object.freeze({
  index: '/learn/',
  headline: '/learn/headline-vs-reality/',
  access: '/learn/who-can-reach-it/',
  impact: '/learn/what-does-the-attacker-get/',
  speed: '/learn/how-fast/',
  detection: '/learn/already-compromised/',
  cvss: '/learn/reading-a-cvss-vector/',
});

// Each entry: label (badge text), and learn (badge link, page + anchor).
export const IMPACT = Object.freeze({
  'rce': { label: 'Remote code execution', learn: LEARN.impact + '#rce' },
  'privilege-escalation': { label: 'Privilege escalation', learn: LEARN.impact + '#privilege-escalation' },
  'info-disclosure': { label: 'Information disclosure', learn: LEARN.impact + '#info-disclosure' },
  'data-tampering': { label: 'Data tampering', learn: LEARN.impact + '#data-tampering' },
  'dos': { label: 'Denial of service', learn: LEARN.impact + '#dos' },
  'auth-bypass': { label: 'Authentication bypass', learn: LEARN.impact + '#auth-bypass' },
  'supply-chain': { label: 'Supply chain', learn: LEARN.impact + '#supply-chain' },
});

export const ACCESS = Object.freeze({
  'unauthenticated-remote': { label: 'Anyone who can reach it, no login', short: 'Remote, no login', learn: LEARN.access + '#unauthenticated-remote' },
  'authenticated-remote': { label: 'Remote, needs a login', short: 'Remote, with login', learn: LEARN.access + '#authenticated-remote' },
  'adjacent-network': { label: 'Same local network', short: 'Local network', learn: LEARN.access + '#adjacent-network' },
  'local-account': { label: 'Needs an account on the machine', short: 'Local account', learn: LEARN.access + '#local-account' },
  'physical': { label: 'Needs physical access', short: 'Physical access', learn: LEARN.access + '#physical' },
});

export const USER_INTERACTION = Object.freeze({
  true: { label: 'Someone has to click or open something', short: 'Needs a user action', learn: LEARN.access + '#user-interaction' },
  false: { label: 'No user action needed', short: 'No user action', learn: LEARN.access + '#user-interaction' },
});

export const TIME_TO_EXPLOIT = Object.freeze({
  'minutes': { label: 'Minutes', learn: LEARN.speed + '#minutes' },
  'hours': { label: 'Hours', learn: LEARN.speed + '#hours' },
  'days': { label: 'Days', learn: LEARN.speed + '#days' },
  'weeks-plus': { label: 'Weeks or more', learn: LEARN.speed + '#weeks-plus' },
});

export const EXPLOIT_MATURITY = Object.freeze({
  'none-known': { label: 'No public exploit known', learn: LEARN.speed + '#none-known' },
  'poc-public': { label: 'Public proof of concept', learn: LEARN.speed + '#poc-public' },
  'exploited-in-the-wild': { label: 'Exploited in the wild', learn: LEARN.speed + '#exploited-in-the-wild' },
});

export const KEV = Object.freeze({
  true: { label: 'On CISA’s KEV list', short: 'Actively exploited (KEV)', learn: LEARN.speed + '#kev' },
  false: { label: 'Not on CISA’s KEV list', short: 'Not on KEV', learn: LEARN.speed + '#kev' },
});

export const STICKERS = Object.freeze({
  'has-logo': { label: 'Has a logo' },
  'has-website': { label: 'Has a website' },
  'named-before-details': { label: 'Named before the details were out' },
  'has-merch': { label: 'Has merch' },
  'is-a-pun': { label: 'Is a pun' },
});

// Badge group names, shown before the value ("Reach: Remote, no login").
export const BADGE_KIND = Object.freeze({
  impact: 'Impact',
  access: 'Reach',
  userInteraction: 'User action',
  timeToExploit: 'Time to exploit',
  exploitMaturity: 'Exploit',
  kev: 'KEV',
});

export const VERDICTS = Object.freeze({
  'fine': { label: 'Fine', detail: 'Not applicable to you', full: 'Fine: not applicable' },
  'remediate': { label: 'Remediate', detail: 'Update or mitigate', full: 'Remediate' },
  'likely-affected': { label: 'Likely affected', detail: 'Investigate', full: 'Likely affected: investigate' },
  'not-enough-info': { label: 'Not enough info yet', detail: 'Some answers are missing', full: 'Not enough info yet' },
});

export const HISTORY_ACTIONS = Object.freeze({
  drafted: 'Drafted',
  updated: 'Updated',
  reviewed: 'Reviewed, no changes',
  published: 'Published',
  retracted: 'Retracted',
});

// PLAN.md §5.9: fixed labels, index = score.
export const LAME_NAME = Object.freeze([
  null,
  'Honestly, fine',
  'Someone had a whiteboard',
  'There’s a logo, isn’t there',
  'Registered a domain before the patch shipped',
  'Has a theme song',
]);

// references[].kind (schema/README.md §4)
export const REFERENCE_KINDS = Object.freeze({
  nvd: 'NVD',
  cve: 'CVE record',
  cna: 'CNA',
  vendor: 'Vendor advisory',
  cisa: 'CISA',
  distro: 'Distribution advisory',
  research: 'Research',
  news: 'News',
  other: 'Other',
});

export const SCORE_SOURCES = Object.freeze({ nvd: 'NVD', cna: 'the CNA' });

const FIELDS = {
  impact: IMPACT,
  access: ACCESS,
  userInteraction: USER_INTERACTION,
  timeToExploit: TIME_TO_EXPLOIT,
  exploitMaturity: EXPLOIT_MATURITY,
  kev: KEV,
  stickers: STICKERS,
  verdict: VERDICTS,
};

// label('access', 'physical') -> 'Needs physical access'. Unknown values come back as-is.
export function label(field, value, { short = false } = {}) {
  const entry = FIELDS[field]?.[String(value)];
  if (!entry) return String(value);
  return (short && entry.short) || entry.label;
}

// learnHref('impact', 'rce') -> '/learn/what-does-the-attacker-get/#rce' (or null).
export function learnHref(field, value) {
  return FIELDS[field]?.[String(value)]?.learn ?? null;
}

// CVSS qualitative rating for a base score (CVSS v3.1 and v4.0 share the bands).
export function severity(score) {
  const s = Number(score);
  if (!Number.isFinite(s)) return 'Unknown';
  if (s >= 9) return 'Critical';
  if (s >= 7) return 'High';
  if (s >= 4) return 'Medium';
  if (s > 0) return 'Low';
  return 'None';
}

// The badge list for a record or index entry, in display order.
export function badgesFor(item, { short = false } = {}) {
  const a = item.assessment ?? item;
  const out = [];
  const push = (field, value) => {
    if (value === undefined || value === null) return;
    out.push({ field, value, kind: BADGE_KIND[field], text: label(field, value, { short }), href: learnHref(field, value) });
  };
  for (const v of a.impact ?? []) push('impact', v);
  push('access', a.access);
  if (typeof a.userInteraction === 'boolean') push('userInteraction', a.userInteraction);
  push('timeToExploit', a.timeToExploit?.bucket ?? a.timeToExploit);
  push('exploitMaturity', a.exploitMaturity);
  const kevListed = item.kev?.listed ?? item.kevListed;
  if (kevListed === true) push('kev', true);
  return out;
}
