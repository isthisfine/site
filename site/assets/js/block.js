// The CVE block (design v2): a card whose head shows the ID, author, date, title, take and
// hype score, and whose body holds the summary, the interview, the verdict and the facts.
// Used by the home list (collapsed, body loaded on first open) and the CVE page (one block,
// open). Data is never HTML: everything is built with h() / textContent.

import { h, clear, extLink, timeEl, daysSince, agoText } from './dom.js';
import { render as renderMarkup } from './markup.js';
import { termNode, autolink } from './glossary.js';
import { mountQuestionnaire } from './questionnaire.js';
import { icon } from './icons.js';
import {
  badgesFor, severity, label, LAME_NAME, STICKERS, HISTORY_ACTIONS, REFERENCE_KINDS, SCORE_SOURCES, LEARN, VERDICTS,
} from './labels.js';

const ICONS = {
  impact: { 'rce': 'terminal', 'privilege-escalation': 'arrow-up', 'info-disclosure': 'eye', 'data-tampering': 'pencil', 'dos': 'ban', 'auth-bypass': 'unlock', 'supply-chain': 'package' },
  access: { 'unauthenticated-remote': 'globe', 'authenticated-remote': 'user', 'adjacent-network': 'wifi', 'local-account': 'laptop', 'physical': 'plug' },
  userInteraction: { true: 'cursor', false: 'cursor-off' },
  timeToExploit: { minutes: 'clock', hours: 'clock', days: 'clock', 'weeks-plus': 'clock' },
  exploitMaturity: { 'none-known': 'shield', 'poc-public': 'flask', 'exploited-in-the-wild': 'target' },
  kev: { true: 'alert' },
};

// Slim verdict bars: one updater per open block, run once per frame on scroll and resize.
const barUpdaters = new Set();
let barFrame = 0;
const queueBars = () => { if (!barFrame) barFrame = requestAnimationFrame(() => { barFrame = 0; barUpdaters.forEach((f) => f()); }); };
if (typeof window !== 'undefined') {
  addEventListener('scroll', queueBars, { passive: true });
  addEventListener('resize', queueBars);
}

const hx = (level, attrs, ...children) => h(`h${Math.min(6, level)}`, attrs, ...children);

// "a; b" or "a, also b" -> ['a', 'B']; anything else stays one line. Display only; data is untouched.
export function splitVersions(str) {
  if (!str) return [];
  return str.split(/;\s*|,\s+(?=also\b)/).map((t) => t.trim().replace(/^also\s+/i, '')).filter(Boolean)
    .map((t) => t[0].toUpperCase() + t.slice(1));
}

// What the collapsed head needs, from a full record or a /cves/index.json entry. Exported for tests.
export function headOf(x) {
  const r = x.review ?? {};
  const authorId = x.author?.id ?? r.lastUpdatedBy ?? r.draftedBy ?? null;
  return {
    id: x.id,
    url: x.url ?? `/cve/${x.id}/`,
    status: x.status ?? 'published',
    title: x.title || x.id,
    tradeName: x.tradeName ?? null,
    takeaway: x.assessment?.takeaway ?? null,
    score: x.official?.cvss?.baseScore ?? x.official?.baseScore ?? null,
    kevListed: (x.kev?.listed ?? x.kevListed) === true,
    authorId,
    authorName: x.author?.displayName ?? x.reviewers?.[authorId]?.displayName ?? null,
    updatedAt: r.lastUpdatedAt ?? x.lastUpdatedAt ?? null,
    fun: x.fun ?? null,
  };
}

function meter(score) {
  return h('span', { class: 'hype__meter', 'aria-hidden': 'true' },
    [1, 2, 3, 4, 5].map((i) => icon('megaphone', `icon ${i <= score ? 'is-on' : 'is-off'}`)));
}
const funScore = (fun) => Math.max(1, Math.min(5, Math.round(Number(fun?.lameNameScore) || 1)));

// Hype (Lame Name) score, top right. Only named CVEs get one.
function hypeChip(hd) {
  if (!hd.tradeName) return null;
  const score = hd.fun ? funScore(hd.fun) : 0;
  return h('div', { class: ['hype', !hd.fun && 'hype--empty'] },
    h('span', { class: 'hype__label' }, 'Hype score', h('span', { class: 'vh' }, ' (just for fun, no effect on your risk)')),
    meter(score),
    h('span', { class: 'hype__text' }, hd.fun ? `${score}/5 · ${LAME_NAME[score]}` : 'Not scored yet'));
}

function glance(x, extra = '') {
  return h('dl', { class: ['glance', extra] }, badgesFor(x).map((b) => h('div', { class: ['glance__item', b.field === 'kev' && 'glance__item--kev'] },
    h('dt', null, icon(ICONS[b.field]?.[String(b.value)] ?? 'shield'), h('span', { class: 'glance__kind' }, b.kind)),
    h('dd', null, h('a', { href: b.href ?? LEARN.index }, b.text)))));
}

function cweLink(c) {
  const m = /^CWE-(\d+)$/.exec(c);
  return m ? extLink(`https://cwe.mitre.org/data/definitions/${m[1]}.html`, c) : c;
}

function meta(rec, reviewers) {
  const c = rec.official?.cvss ?? {};
  const r = rec.review ?? {};
  const kev = rec.kev ?? {};
  const person = (id) => h('a', { href: `/reviewers/#${encodeURIComponent(id)}` }, reviewers[id]?.displayName ?? id);
  const row = (k, ...v) => [h('dt', null, k), h('dd', null, ...v)];
  return h('dl', { class: 'meta' },
    row('Official score', `${c.baseScore ?? '?'} ${severity(c.baseScore)} (CVSS ${c.version ?? '?'})`),
    c.vector ? row('Vector', h('code', null, c.vector), ' ', h('a', { href: LEARN.cvss }, 'How to read it')) : null,
    row('Score source', c.sourceName ?? SCORE_SOURCES[c.source] ?? c.source ?? 'unknown'),
    row('CISA KEV', kev.listed ? ['Listed', kev.dateAdded ? [' since ', timeEl(kev.dateAdded)] : null] : ['Not listed', kev.checkedAt ? [' as of ', timeEl(kev.checkedAt)] : null]),
    rec.official?.cwe?.length ? row('Weakness', rec.official.cwe.map((w, i) => [i ? ', ' : '', cweLink(w)])) : null,
    rec.aliases?.length ? row('Aliases', rec.aliases.join(', ')) : null,
    rec.official?.publishedAt ? row('CVE published', timeEl(rec.official.publishedAt)) : null,
    r.publishedAt ? row('Published', timeEl(r.publishedAt), r.publishedBy ? [' by ', person(r.publishedBy)] : null) : null,
    r.lastUpdatedAt ? row('Updated', timeEl(r.lastUpdatedAt), r.lastUpdatedBy ? [' by ', person(r.lastUpdatedBy)] : null) : null,
    row('Last reviewed', r.lastReviewedAt ? agoText(daysSince(r.lastReviewedAt)) : 'Not yet reviewed by a person'),
    rec.epssUrl ? row('EPSS', extLink(rec.epssUrl, 'Current score (FIRST)')) : null,
    row('Updates', h('a', { href: `/cves/${rec.id}.xml` }, 'Atom feed'), ' · ', h('a', { href: `/cves/${rec.id}.json` }, 'JSON record')));
}

function promptBox(rec, P, level) {
  const text = rec.agentPrompt?.text;
  if (!text) return null;
  const ta = h('textarea', { id: `${P}prompt`, class: 'prompt__text', readonly: true, rows: '9', spellcheck: 'false' });
  ta.value = text;
  const status = h('span', { class: 'copy-status', 'aria-live': 'polite' });
  const btn = h('button', { type: 'button', class: 'btn btn--small' }, icon('copy'), 'Copy prompt');
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      status.textContent = 'Copied.';
    } catch {
      ta.focus();
      ta.select();
      status.textContent = 'Selected. Press Ctrl+C (or ⌘C) to copy.';
    }
    setTimeout(() => { status.textContent = ''; }, 4000);
  });
  return h('div', { class: 'prompt' },
    hx(level, { class: 'aside__title' }, h('label', { for: `${P}prompt` }, 'Prompt for your AI agent')),
    h('p', { class: 'hint' }, 'Read-only checks; it waits for your OK before each command.'),
    ta,
    h('div', { class: 'prompt__bar' }, btn, status));
}

function fold(id, title, ...content) {
  return h('details', { class: 'fold', id }, h('summary', { class: 'fold__title' }, title), h('div', { class: 'fold__body' }, content));
}

function lameFold(rec, P) {
  if (!rec.tradeName || !rec.fun) return null;
  const fun = rec.fun;
  const score = funScore(fun);
  return fold(`${P}lame-name`, 'Lame Name Score',
    h('div', { class: 'lame no-autolink' },
      h('p', { class: 'lame__note' }, 'Just for fun: this has no effect on your risk.'),
      h('p', { class: 'lame__score' }, meter(score),
        h('span', { class: 'vh' }, `${score} out of 5: `),
        h('span', { class: 'lame__label' }, LAME_NAME[score])),
      fun.roast ? h('p', { class: 'lame__roast' }, fun.roast) : null,
      fun.stickers?.length ? h('ul', { class: 'stickers', 'aria-label': 'Stickers' },
        fun.stickers.map((k) => h('li', { class: 'sticker' }, STICKERS[k]?.label ?? k))) : null,
      h('p', { class: 'hint' }, h('a', { href: '/hall-of-hype/' }, 'See the Hall of Hype'))));
}

// ---------- Body ----------

function buildBody(rec, glossary, art, P, level) {
  const sub = level + 1;
  const refs = new Map((rec.references ?? []).map((r, i) => [r.id, { n: i + 1, title: r.title }]));
  const text = (s, opts = {}) => renderMarkup(s ?? '', {
    ...opts, refs, refPrefix: P,
    // Unknown term ids render as their raw source (schema/README.md §3.2 step 5).
    term: (id, shown, raw) => {
      if (!glossary) return document.createTextNode(shown ?? id);
      const e = glossary.byId.get(id);
      return e ? termNode(id, shown, e) : document.createTextNode(raw);
    },
  });
  const reviewers = rec.reviewers ?? {};
  const a = rec.assessment ?? {};
  const auto = [];

  // Main column, part 1: summary + interview
  const jump = h('a', { class: 'jump', href: `#${P}check-title` }, 'Skip to the questions');
  const digest = h('div', { class: 'digest' },
    a.takeaway ? h('p', { class: 'digest__lead' }, a.takeaway) : null,
    a.reality ? text(a.reality) : null);
  auto.push(digest);
  const questionsEl = h('div');
  const verdictEl = h('div', { class: 'verdict-slot' });
  const interview = rec.questions?.length
    ? h('section', { class: 'interview', id: `${P}check`, 'aria-labelledby': `${P}title ${P}check-title` },
      hx(sub, { id: `${P}check-title`, class: 'interview__title', tabindex: '-1' }, 'Does this affect you?'),
      h('div', { class: 'interview__box' }, questionsEl))
    : null;

  // Main column, part 2: versions and collapsibles.
  // One product per row: header, then labelled Affected / Fixed in rows; notes behind a disclosure.
  const affected = (rec.affected ?? []).map((x) => {
    const parts = splitVersions(x.versions);
    return h('div', { class: 'product' },
      h('p', { class: 'product__head' }, h('strong', null, x.product), x.vendor ? h('span', { class: 'product__vendor' }, x.vendor) : null),
      h('dl', { class: 'product__rows' },
        h('dt', null, 'Affected'),
        h('dd', null, parts.length > 1 ? h('ul', { class: 'product__list' }, parts.map((t) => h('li', null, t))) : (x.versions ?? 'Unknown')),
        h('dt', null, 'Fixed in'),
        h('dd', null, x.fixedIn?.length
          ? h('ul', { class: 'chips' }, x.fixedIn.map((v) => h('li', null, h('code', { class: 'chip' }, v))))
          : 'No fix listed')),
      x.notes ? h('details', { class: 'product__notes' },
        h('summary', null, 'Notes', h('span', { class: 'vh' }, ` on ${x.product}`)),
        h('div', { class: 'fold__body' }, text(x.notes))) : null);
  });
  const rem = rec.remediation ?? {};
  const fixes = [
    ...(rem.updates ?? []).map((u) => h('li', null, h('strong', null, `Update ${u.product}`), u.target ? ` to ${u.target}.` : '.', u.notes ? [' ', text(u.notes, { inline: true })] : null)),
    ...(rem.mitigations ?? []).map((m) => h('li', null, h('strong', null, 'Mitigate: '), text(m.text, { inline: true }))),
  ];
  const detection = rec.detection ?? [];
  const history = [...(rec.history ?? [])].sort((x, y) => String(y.at).localeCompare(String(x.at)));
  const folds = [
    affected.length ? h('section', { class: 'products', 'aria-labelledby': `${P}title ${P}affected` }, hx(sub, { id: `${P}affected` }, 'Affected and fixed versions'), affected) : null,
    detection.length ? fold(`${P}detection`, 'Am I already compromised?',
      h('p', { class: 'section__intro' }, 'Signs that someone may already have used this. ', h('a', { href: LEARN.detection }, 'Detection basics')),
      h('ul', { class: 'steps' }, detection.map((d) => h('li', { id: d.id ? `${P}detect-${d.id}` : null },
        h('div', { class: 'steps__title' }, text(d.sign)),
        d.howWouldIKnow ? text(d.howWouldIKnow) : null,
        d.agentHint ? h('p', { class: 'hint' }, h('span', { class: 'hint__label' }, 'For an agent: '), d.agentHint) : null)))) : null,
    fixes.length ? fold(`${P}remediation`, 'Fixes and mitigations', h('ul', null, fixes)) : null,
    rec.official?.description ? fold(`${P}description`, 'Official description', h('p', { class: 'no-autolink' }, rec.official.description)) : null,
    lameFold(rec, P),
    rec.references?.length ? fold(`${P}references`, 'References', h('ol', { class: 'refs' }, rec.references.map((r) => h('li', { id: `${P}ref-${r.id}` },
      extLink(r.url, r.title ?? r.url), ' ', h('span', { class: 'refs__kind' }, `(${REFERENCE_KINDS[r.kind] ?? r.kind ?? 'source'})`))))) : null,
    history.length ? fold(`${P}history`, 'Review history', h('ol', { class: 'history' }, history.map((e) => {
      const fields = (e.fields ?? []).filter((f) => f !== '*');
      return h('li', null,
        h('div', { class: 'history__head' },
          h('span', { class: 'history__action' }, HISTORY_ACTIONS[e.action] ?? e.action),
          h('span', null, 'by ', h('a', { href: `/reviewers/#${encodeURIComponent(e.by)}` }, reviewers[e.by]?.displayName ?? e.by)),
          h('span', { class: 'history__when' }, timeEl(e.at)),
          e.aiSuggested ? h('span', { class: 'ai-tag' }, reviewers[e.by]?.kind === 'ai' ? 'AI-written' : ['AI-suggested text, approved by ', reviewers[e.by]?.displayName ?? e.by]) : null),
        e.summary ? h('p', { class: 'history__summary' }, e.summary) : null,
        fields.length ? h('p', { class: 'history__fields' }, `Changed: ${fields.join(', ')}`) : null);
    }))) : null,
  ].filter(Boolean);
  auto.push(...folds.filter((f) => !f.querySelector(':scope > .fold__body > .lame')));

  // Aside: verdict, at a glance, details, agent prompt. The full verdict stays in normal flow.
  // A slim bar pins to the top of the right column only over its empty stretch, while the
  // interview is still on screen; otherwise nothing pins.
  const barLabel = h('span', { class: 'verdict-bar__label' }, 'No verdict yet');
  const bar = h('div', { class: 'verdict-bar', 'data-status': 'pending' },
    barLabel, h('a', { class: 'verdict-bar__link', href: `#${P}verdict` },
      h('span', { 'aria-hidden': 'true' }, '↑ '), 'Full verdict', h('span', { class: 'vh' }, ` for ${rec.id}`)));
  const full = h('div', { class: 'aside__verdict', id: `${P}verdict`, tabindex: '-1' },
    hx(sub, { class: 'aside__title' }, 'Verdict'), verdictEl);
  const aside = h('aside', { class: 'block__aside', 'aria-label': `Verdict and facts for ${rec.id}` },
    interview ? [bar, full] : null,
    hx(sub, { class: 'aside__title' }, 'At a glance'), glance(rec),
    hx(sub, { class: 'aside__title' }, 'Details'), meta(rec, reviewers),
    promptBox(rec, P, sub));
  const lead = h('div', { class: 'block__lead' }, interview ? jump : null, digest, interview);

  if (interview) {
    const updateBar = () => {
      if (!art.isConnected) return;   // filtered out of the home list for now
      const sideBySide = !art.querySelector('.block__body').hidden
        && aside.getBoundingClientRect().left >= lead.getBoundingClientRect().right;
      const iv = interview.getBoundingClientRect();
      const asideEnd = aside.lastElementChild.getBoundingClientRect().bottom;
      const show = bar.contains(document.activeElement)   // never hide the bar out from under its own focused link
        || (sideBySide && asideEnd < 0 && iv.bottom > bar.offsetHeight + 16 && iv.top < innerHeight);
      bar.classList.toggle('is-shown', show);
    };
    barUpdaters.add(updateBar);
    art.addEventListener('focusout', queueBars);
    // Focus is never left under the bar (WCAG 2.4.11): scroll-margin-top in CSS, plus this backstop
    // for controls the browser counts as already visible, such as a tall textarea half under it.
    art.addEventListener('focusin', (e) => {
      updateBar();
      if (!bar.classList.contains('is-shown') || bar.contains(e.target)) return;
      const r = e.target.getBoundingClientRect(), v = bar.getBoundingClientRect();
      if (r.top < v.bottom && r.bottom > v.top && r.left < v.right && r.right > v.left) window.scrollBy(0, r.top - v.bottom - 16);
    });
    mountQuestionnaire({
      record: rec, questionsEl, verdictEl, text, idPrefix: P,
      hasDetection: detection.length > 0, detectionHref: `#${P}detection`, pendingWhere: '',
      onVerdict: (v) => {
        if (v) art.dataset.verdict = v; else delete art.dataset.verdict;
        bar.dataset.status = v ?? 'pending';
        barLabel.textContent = v ? `Verdict: ${VERDICTS[v]?.label ?? v}` : 'No verdict yet';
      },
    });
    requestAnimationFrame(updateBar);
  }
  if (glossary) for (const s of auto) autolink(s);
  return h('div', { class: 'block__grid' }, lead, aside, h('div', { class: 'block__more' }, folds));
}

// ---------- Block ----------

/**
 * cveBlock(x, opts) -> <article class="block">
 *   x        a full record, or an index entry when opts.load is given
 *   load     async () => full record, called on first open (home list)
 *   glossary a glossary, or a promise of one (or null)
 *   level    heading level of the title (3 on home, 1 on the CVE page); body headings use level + 1
 *   prefix   prepended to every id inside the block ('' on the CVE page, '<ID>-' on home)
 *   open     start expanded
 *   linkId   make the CVE id in the head a link to its own page
 */
export function cveBlock(x, { load = null, glossary = null, level = 3, prefix = `${x.id}-`, open = false, linkId = false } = {}) {
  const P = prefix;
  const hd = headOf(x);
  const sev = severity(hd.score);
  const bodyId = `${P}body`;
  const body = h('div', { class: 'block__body', id: bodyId, hidden: true });
  const art = h('article', { class: 'block', id: P ? x.id : 'cve', 'data-severity': sev.toLowerCase(), 'aria-labelledby': `${P}title` });

  const toggle = h('button', { type: 'button', class: 'block__toggle', 'aria-expanded': 'false', 'aria-controls': bodyId },
    hd.tradeName ? h('span', { class: 'block__trade' }, hd.tradeName) : null,
    h('span', { class: 'block__name' }, hd.title),
    icon('chevron', 'icon block__chev'));
  let state = 'empty';   // empty -> loading -> built
  const build = async () => {
    state = 'loading';
    body.append(h('p', { class: 'empty' }, 'Loading…'));
    try {
      const [rec, g] = await Promise.all([load ? load() : x, Promise.resolve(glossary).catch(() => null)]);
      clear(body).append(buildBody(rec, g, art, P, level));
      state = 'built';
    } catch {
      clear(body).append(h('p', { class: 'banner banner--error' }, 'Couldn’t load this CVE. ', h('a', { href: hd.url }, 'Open its page'), ' or try again.'));
      state = 'empty';
    }
    queueBars();
  };
  const setOpen = (isOpen) => {
    if (isOpen && state === 'empty') build();
    toggle.setAttribute('aria-expanded', String(isOpen));
    body.hidden = !isOpen;
    art.classList.toggle('is-open', isOpen);
    queueBars();
  };
  toggle.addEventListener('click', () => {
    setOpen(toggle.getAttribute('aria-expanded') !== 'true');
    // Keep the button in view; focus stays on it. No smooth scroll under reduced motion.
    toggle.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  });
  art.openBlock = () => setOpen(true);

  const idEl = linkId ? h('a', { class: 'block__id', href: hd.url }, hd.id) : h('span', { class: 'block__id' }, hd.id);
  art.append(
    h('div', { class: 'block__rail', 'aria-hidden': 'true' }),
    h('div', { class: 'block__main' },
      h('header', { class: 'block__head' },
        hx(level, { class: 'block__title', id: `${P}title` }, toggle),
        h('p', { class: 'block__meta' },
          idEl,
          hd.authorName ? h('a', { href: `/reviewers/#${encodeURIComponent(hd.authorId)}` }, hd.authorName) : null,
          hd.updatedAt ? h('span', null, 'Updated ', timeEl(hd.updatedAt)) : null,
          hd.status === 'draft' ? h('span', { class: 'status-tag' }, 'Draft, pending review') : null),
        h('div', { class: 'block__side' }, hypeChip(hd), glance(x, 'glance--head')),
        hd.takeaway ? h('p', { class: 'block__take' }, hd.takeaway) : null,
        h('p', { class: 'block__facts' }, `Official CVSS ${hd.score ?? '?'} · ${sev}`, hd.kevListed ? ' · On CISA KEV' : '')),
      body));
  if (open) setOpen(true);
  return art;
}

// Open the block and any closed <details> around an in-page target.
export function reveal(id) {
  const el = id && document.getElementById(id);
  if (!el) return;
  el.closest('.block')?.openBlock?.();
  for (let d = el.closest('details'); d; d = d.parentElement?.closest('details')) d.open = true;
  if (el.tagName === 'DETAILS') el.open = true;
}

// In-page links (citations, "Skip to the questions", "Full verdict") open what they point into.
export function installReveal() {
  document.addEventListener('click', (e) => {
    const a = e.target.closest?.('a[href^="#"]');
    if (a) reveal(decodeURIComponent(a.getAttribute('href').slice(1)));
  });
  // Typed or back/forward fragment changes don't click anything: open the target, then show it.
  addEventListener('hashchange', () => {
    const id = decodeURIComponent(location.hash.slice(1));
    reveal(id);
    document.getElementById(id)?.scrollIntoView();
  });
}
