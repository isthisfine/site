// Tiny DOM builder. Text always goes in as text nodes; there is no path from a
// string to HTML here, by design (PLAN.md §2 rule 5).

// h('a', { href: '/x', class: 'btn', text: 'Go' }, child, [more, children])
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  apply(el, attrs);
  append(el, children);
  return el;
}

function apply(el, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    else if (k === 'text') el.textContent = String(v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === 'hidden') el.hidden = true;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// External link per PLAN.md §2 rule 8.
export function extLink(href, text, attrs = {}) {
  return h('a', { ...attrs, href: safeUrl(href), target: '_blank', rel: 'noopener noreferrer' }, text);
}

// Only http(s) and same-site relative URLs survive; anything else becomes '#'.
export function safeUrl(url) {
  const s = String(url ?? '').trim();
  if (/^https?:\/\//i.test(s)) return s;
  if (/^\/(?!\/)/.test(s) || s.startsWith('#')) return s;
  return '#';
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

// Dates in data are ISO strings; show them in UTC so everyone sees the same day.
const dateFmt = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });

export function parseDate(iso) {
  if (!iso) return null;
  const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(iso) ? iso + 'T00:00:00Z' : iso);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDate(iso) {
  const d = parseDate(iso);
  return d ? dateFmt.format(d) : 'unknown date';
}

export function timeEl(iso) {
  return h('time', { datetime: iso || null }, formatDate(iso));
}

// Whole days between an ISO date and now (or `now`), never negative.
export function daysSince(iso, now = new Date()) {
  const d = parseDate(iso);
  if (!d) return null;
  return Math.max(0, Math.floor((now.getTime() - d.getTime()) / 86400000));
}

export function agoText(days) {
  if (days === null) return 'on an unknown date';
  if (days === 0) return 'today';
  if (days === 1) return 'yesterday';
  return `${days} days ago`;
}

export async function fetchJSON(url) {
  const res = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}
