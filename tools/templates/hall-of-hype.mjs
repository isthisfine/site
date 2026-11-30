// /hall-of-hype/ (PLAN.md §5.9): named CVEs ranked by Lame Name Score, then newest first.
// Roast the name and the marketing, never the people.
import { html } from '../lib/html.mjs';
import { pageUrl } from '../lib/derive.mjs';
import { page, pageTitle } from './layout.mjs';

const DEFAULT_LAME = [null, 'Honestly, fine', 'Someone had a whiteboard', 'There’s a logo, isn’t there', 'Registered a domain before the patch shipped', 'Has a theme song'];

export function hypeRanking(records) {
  return records
    .filter((r) => r.tradeName && r.fun)
    .sort(
      (a, b) =>
        b.fun.lameNameScore - a.fun.lameNameScore ||
        (a.official.publishedAt < b.official.publishedAt ? 1 : a.official.publishedAt > b.official.publishedAt ? -1 : 0) ||
        (a.id < b.id ? -1 : 1),
    );
}

// The megaphone from frontend's site/assets/js/icons.js (SHAPES.megaphone), drawn as static inline
// SVG so this server-rendered page matches the CVE pages' hype meter. No style attribute (CSP);
// site.css styles .icon and .hype__meter. tools/test/generate.test.mjs fails if icons.js changes it.
export const MEGAPHONE_PATH = 'M3 10v4h4l8 5V5L7 10H3zM18 9a4 4 0 0 1 0 6';

/** Five megaphones, the first `score` lit: the same markup the CVE pages build with icon(). */
export function hypeMeter(score) {
  const one = (on) => html`<svg class="icon ${on ? 'is-on' : 'is-off'}" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="${MEGAPHONE_PATH}"/></svg>`;
  return html`<span class="hype__meter" aria-hidden="true">${[1, 2, 3, 4, 5].map((i) => one(i <= score))}</span>`;
}

export function hallOfHypePage(records, { labels } = {}) {
  const lame = labels?.LAME_NAME ?? DEFAULT_LAME;
  const stickers = labels?.STICKERS ?? {};
  const ranked = hypeRanking(records);
  const items = ranked.map(
    (r) => html`<li>
<h2><a href="${pageUrl(r.id)}">${r.tradeName}</a> <span class="cve-row__id">${r.id}</span></h2>
<p class="lame__score">${hypeMeter(r.fun.lameNameScore)}<span class="vh">Lame Name Score ${r.fun.lameNameScore} of 5:</span> <span class="lame__label">${lame[r.fun.lameNameScore]}</span></p>
<p class="lame__roast">${r.fun.roast}</p>
${r.fun.stickers?.length ? html`<ul class="stickers" aria-label="Stickers">${r.fun.stickers.map((s) => html`<li class="sticker">${stickers[s]?.label ?? s}</li>`)}</ul>
` : ''}</li>
`,
  );
  const body = html`<h1>Hall of Hype</h1>
<p class="lede">CVEs with marketing names, ranked by how hard the name is trying. Just for fun: this has no effect on your risk.</p>
<p>The hype score runs from one to five. It rates the name and the launch campaign, never the researchers who found the bug or the people who had to patch it. The real assessment is on each CVE's page.</p>
${ranked.length ? html`<ol class="hype-list">
${items}</ol>` : html`<p class="empty">No named CVE has a Lame Name Score yet.</p>`}`;
  return page({
    title: pageTitle('Hall of Hype: CVEs ranked by Lame Name Score'),
    description: 'Named CVEs ranked by Lame Name Score, from "Honestly, fine" to "Has a theme song". Just for fun; it has no effect on your risk.',
    path: '/hall-of-hype/',
    body,
  });
}
