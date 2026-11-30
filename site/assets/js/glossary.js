// Glossary pop-ups (PLAN.md §5.5).
// - Auto-links the first mention of each term or alias per section
//   (case-insensitive, whole word, never inside code, links, buttons or headings).
// - Forced links come from {{term:id}} markup (via markup.js) or, in hand-written
//   HTML, <a href="/learn/…" data-term="id">text</a>, which keeps working without JS.
// - Pop-ups open by keyboard, close with Esc (focus returns to the term),
//   and use aria-expanded + role="dialog".
// buildMatcher/findMentions are pure; everything else touches the DOM only when called.

import { h, safeUrl, fetchJSON } from './dom.js';
import { render } from './markup.js';

const GLOSSARY_URL = '/glossary.json';
const SKIP = 'code, pre, kbd, samp, a, button, label, summary, legend, h1, h2, h3, h4, h5, h6, script, style, textarea, select, .term-wrap, .no-autolink, .badge, .cite, .cve-head__id';
const LETTER = '[\\p{L}\\p{N}_]';

let state = null;   // { entries, byId, matcher } once loaded
let loading = null;
let popCount = 0;
let open = null;    // { btn, pop }

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

// Build one regex for every term and alias, longest first. Pure.
export function buildMatcher(entries) {
  const lookup = new Map();
  for (const e of entries) {
    for (const name of [e.term, ...(e.aliases ?? [])]) {
      const key = String(name ?? '').trim().toLowerCase();
      if (key && !lookup.has(key)) lookup.set(key, e.id);
    }
  }
  if (!lookup.size) return { re: null, lookup };
  const alts = [...lookup.keys()].sort((a, b) => b.length - a.length).map(escapeRe);
  // Not part of a longer word, and not glued to a hyphenated id like CVE-2024-1234.
  const re = new RegExp(`(?<!${LETTER}|-)(?:${alts.join('|')})(?!${LETTER}|-${LETTER})`, 'giu');
  return { re, lookup };
}

// First mentions in `text` of terms not yet in `used` (a Set of ids, updated in place).
export function findMentions(text, matcher, used = new Set()) {
  const out = [];
  if (!matcher?.re) return out;
  matcher.re.lastIndex = 0;
  let m;
  while ((m = matcher.re.exec(text))) {
    const id = matcher.lookup.get(m[0].toLowerCase());
    if (id && !used.has(id)) {
      used.add(id);
      out.push({ start: m.index, end: m.index + m[0].length, id, text: m[0] });
    }
  }
  return out;
}

export function loadGlossary() {
  if (state) return Promise.resolve(state);
  if (!loading) {
    loading = fetchJSON(GLOSSARY_URL).then((data) => {
      const entries = Array.isArray(data) ? data : (data.terms ?? data.entries ?? []);
      state = { entries, byId: new Map(entries.map((e) => [e.id, e])), matcher: buildMatcher(entries) };
      return state;
    }).catch((err) => {
      loading = null;
      throw err;
    });
  }
  return loading;
}

// A term button. `entry` may be null (glossary not loaded); the text still renders.
export function termNode(id, text, entry = state?.byId.get(id)) {
  if (!entry) return document.createTextNode(text ?? id);
  installListeners();
  const btn = h('button', { type: 'button', class: 'term', 'aria-expanded': 'false', 'data-term': entry.id }, text ?? entry.term);
  return h('span', { class: 'term-wrap' }, btn);
}

// Auto-link first mentions inside `section`. `used` carries ids already linked
export function autolink(section, used = new Set(), glossary = state) {
  if (!glossary?.matcher?.re || !section) return used;
  for (const b of section.querySelectorAll('.term[data-term]')) used.add(b.dataset.term);
  const walker = document.createTreeWalker(section, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      if (!node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      const parent = node.parentElement;
      if (!parent || parent.closest(SKIP)) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (const node of nodes) {
    const found = findMentions(node.nodeValue, glossary.matcher, used);
    if (!found.length) continue;
    const text = node.nodeValue;
    const frag = document.createDocumentFragment();
    let last = 0;
    for (const f of found) {
      if (f.start > last) frag.append(text.slice(last, f.start));
      frag.append(termNode(f.id, f.text, glossary.byId.get(f.id)));
      last = f.end;
    }
    if (last < text.length) frag.append(text.slice(last));
    node.replaceWith(frag);
  }
  return used;
}

// Hand-written pages: upgrade <a data-term> links, then auto-link each section.
// Sections are [data-autolink] elements, else each <section> in .prose, else .prose.
export function enhanceStatic(root = document.querySelector('main')) {
  if (!root || !state) return;
  for (const a of root.querySelectorAll('a[data-term]')) {
    const entry = state.byId.get(a.dataset.term);
    if (entry) a.replaceWith(termNode(entry.id, a.textContent, entry));
  }
  let sections = [...root.querySelectorAll('[data-autolink]')];
  if (!sections.length) {
    for (const prose of root.querySelectorAll('.prose')) {
      const inner = prose.querySelectorAll(':scope > section');
      sections.push(...(inner.length ? inner : [prose]));
    }
  }
  for (const s of sections) autolink(s);
}

// ---------- Pop-up behaviour ----------

let listening = false;
function installListeners() {
  if (listening || typeof document === 'undefined') return;
  listening = true;
  document.addEventListener('click', (ev) => {
    const btn = ev.target.closest?.('.term[data-term]');
    if (btn) {
      ev.preventDefault();
      if (open?.btn === btn) close(true);
      else show(btn);
      return;
    }
    if (ev.target.closest?.('.term-pop__close')) { close(true); return; }
    if (open && !open.pop.contains(ev.target)) close(false);
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && open) {
      ev.preventDefault();
      close(true);
    }
  });
  document.addEventListener('focusin', (ev) => {
    if (open && !open.btn.parentElement.contains(ev.target)) close(false);
  });
  window.addEventListener('resize', () => { if (open) place(open.pop); });
}

function buildPop(btn, entry) {
  const id = `term-pop-${++popCount}`;
  const titleId = `${id}-title`;
  const foot = h('span', { class: 'term-pop__foot' },
    entry.learnMore ? h('a', { href: safeUrl(entry.learnMore) }, `More on ${entry.term}`) : h('span'),
    h('button', { type: 'button', class: 'term-pop__close' }, 'Close'));
  const pop = h('span', { class: 'term-pop', id, role: 'dialog', 'aria-labelledby': titleId, tabindex: '-1', hidden: true },
    h('span', { class: 'term-pop__title', id: titleId }, entry.term),
    h('span', { class: 'term-pop__body' }, render(entry.short ?? '', { inline: true })),
    foot);
  btn.setAttribute('aria-controls', id);
  btn.after(pop);
  return pop;
}

function show(btn) {
  const entry = state?.byId.get(btn.dataset.term);
  if (!entry) return;
  if (open) close(false);
  const next = btn.nextElementSibling;
  const pop = next?.classList.contains('term-pop') ? next : buildPop(btn, entry);
  pop.hidden = false;
  btn.setAttribute('aria-expanded', 'true');
  open = { btn, pop };
  place(pop);
  pop.focus();
}

function close(returnFocus) {
  if (!open) return;
  const { btn, pop } = open;
  open = null;
  pop.hidden = true;
  btn.setAttribute('aria-expanded', 'false');
  if (returnFocus) btn.focus();
}

// Keep the pop-up on screen on wide layouts (narrow layouts pin it to the bottom in CSS).
function place(pop) {
  pop.style.setProperty('--pop-shift', '0px');
  if (window.innerWidth <= 640) return;
  const r = pop.getBoundingClientRect();
  const margin = 16;
  let shift = 0;
  if (r.right > window.innerWidth - margin) shift = window.innerWidth - margin - r.right;
  if (r.left + shift < margin) shift = margin - r.left;
  pop.style.setProperty('--pop-shift', `${Math.round(shift)}px`);
}
