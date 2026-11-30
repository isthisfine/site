// /reviewers/ (PLAN.md §5.8): avatar (local copy or initials), name, profile links, and the CVEs
// each reviewer drafted, reviewed or published.
import { html, safeHref } from '../lib/html.mjs';
import { pageUrl } from '../lib/derive.mjs';
import { page, pageTitle } from './layout.mjs';
import { cveName } from './feeds.mjs';

export function initials(name) {
  const words = String(name)
    .replace(/\([^)]*\)/g, ' ')
    .split(/\s+/)
    .filter((w) => /\p{L}/u.test(w));
  const letters = words.length > 1 ? [words[0], words[words.length - 1]] : words.slice(0, 1);
  return letters.map((w) => [...w.replace(/^[^\p{L}]+/u, '')][0]?.toUpperCase() ?? '').join('') || '?';
}

const ROLES = [
  ['drafted', 'Drafted'],
  ['reviewed', 'Reviewed'],
  ['published', 'Published'],
];

/** { reviewerId: { drafted: [rec], reviewed: [rec], published: [rec] } }, each list sorted by id. */
export function contributions(records) {
  const out = new Map();
  for (const rec of records) {
    for (const h of rec.history ?? []) {
      if (!ROLES.some(([a]) => a === h.action)) continue;
      if (!out.has(h.by)) out.set(h.by, { drafted: [], reviewed: [], published: [] });
      const list = out.get(h.by)[h.action];
      if (!list.includes(rec)) list.push(rec);
    }
  }
  for (const roles of out.values()) for (const k of Object.keys(roles)) roles[k].sort((a, b) => (a.id < b.id ? -1 : 1));
  return out;
}

function person(r, roles) {
  const avatar = r.avatar
    ? html`<img class="avatar" src="/${r.avatar}" width="160" height="160" alt="" loading="lazy" decoding="async">`
    : html`<span class="avatar avatar--initials" aria-hidden="true">${initials(r.displayName)}</span>`;
  const links = [
    safeHref(r.linkedinUrl) && html`<li><a href="${r.linkedinUrl}" target="_blank" rel="noopener noreferrer">LinkedIn</a></li>`,
    safeHref(r.gravatarUrl) && html`<li><a href="${r.gravatarUrl}" target="_blank" rel="noopener noreferrer">Gravatar profile</a></li>`,
  ].filter(Boolean);
  const rows = ROLES.map(([key, label]) => {
    const recs = roles?.[key] ?? [];
    return html`<dt>${label}</dt>
<dd>${recs.length ? recs.map((rec, i) => html`${i ? ', ' : ''}<a href="${pageUrl(rec.id)}">${cveName(rec)}</a>`) : 'None yet'}</dd>
`;
  });
  return html`<li class="person" id="${r.id}">
${avatar}
<div>
<h2>${r.displayName}${r.kind === 'ai' ? html` <span class="ai-tag">AI agent</span>` : ''}</h2>
${r.kind === 'ai' ? html`<p>An AI agent team that drafts entries and suggests text. A human reviews and publishes every entry.</p>
` : ''}${links.length ? html`<ul class="person__links">${links}</ul>
` : ''}<dl class="kv">
${rows}</dl>
</div>
</li>
`;
}

export function reviewersPage(reviewers, records) {
  const byPerson = contributions(records);
  // Humans first, then AI, each in data order.
  const ordered = [...reviewers.filter((r) => r.kind !== 'ai'), ...reviewers.filter((r) => r.kind === 'ai')];
  const body = html`<h1>Reviewers</h1>
<p class="lede">The people who draft, check and publish entries on this site, and the AI agent team that helps them. Each entry's review history shows who did what, and when.</p>
<ul class="people">
${ordered.map((r) => person(r, byPerson.get(r.id)))}</ul>`;
  return page({
    title: pageTitle('Reviewers: who checks each entry'),
    description: 'Who drafted, reviewed and published each CVE entry on isthisfine.com, including the AI agent team that helps.',
    path: '/reviewers/',
    body,
  });
}
