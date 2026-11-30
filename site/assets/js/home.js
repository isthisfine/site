// Home page: the CVE list (PLAN.md §5.3) as CVE blocks, loaded from /cves/index.json.
// Filters: impact, access, time to exploit, KEV. Text search over ids, trade
// names, aliases, vendors and products. Filter state lives in the URL query so
// a filtered view can be shared; nothing else is stored.

import './shell.js';
import { h, clear, fetchJSON, safeUrl } from './dom.js';
import { IMPACT, ACCESS, TIME_TO_EXPLOIT } from './labels.js';
import { loadGlossary } from './glossary.js';
import { cveBlock, installReveal } from './block.js';

const INDEX_URL = '/cves/index.json';

// Flatten one /cves/index.json entry (tools/lib/derive.mjs indexEntry). Exported for tests.
export function normalizeEntry(e) {
  const a = e.assessment ?? {};
  const o = e.official ?? {};
  const affected = e.affected ?? [];
  return {
    id: e.id,
    url: safeUrl(e.url ?? `/cve/${e.id}/`),
    status: e.status ?? 'published',
    title: e.title ?? '',
    tradeName: e.tradeName ?? null,
    aliases: e.aliases ?? [],
    takeaway: a.takeaway ?? null,
    score: o.baseScore ?? null,
    cvssVersion: o.version ?? null,
    scoreSource: o.source ?? null,
    impact: a.impact ?? [],
    access: a.access ?? null,
    timeToExploit: a.timeToExploit?.bucket ?? null,
    exploitMaturity: a.exploitMaturity ?? null,
    kevListed: e.kev?.listed === true,
    vendors: affected.map((x) => x.vendor).filter(Boolean),
    products: affected.map((x) => x.product).filter(Boolean),
    lastUpdatedAt: e.review?.lastUpdatedAt ?? null,
  };
}

export function searchText(n) {
  return [n.id, n.tradeName, ...n.aliases, ...n.vendors, ...n.products, n.title].filter(Boolean).join(' ').toLowerCase();
}

// Filter + sort. `f` = { q, impact, access, speed, kev }. Exported for tests.
export function filterEntries(list, f) {
  const words = String(f.q ?? '').toLowerCase().split(/\s+/).filter(Boolean);
  return list
    .filter((n) => !f.impact || n.impact.includes(f.impact))
    .filter((n) => !f.access || n.access === f.access)
    .filter((n) => !f.speed || n.timeToExploit === f.speed)
    .filter((n) => !f.kev || n.kevListed)
    .filter((n) => {
      if (!words.length) return true;
      const hay = searchText(n);
      return words.every((w) => hay.includes(w));
    })
    .sort((a, b) => String(b.lastUpdatedAt ?? '').localeCompare(String(a.lastUpdatedAt ?? '')) || a.id.localeCompare(b.id));
}

// ---------- DOM ----------

const FILTER_KEYS = ['q', 'impact', 'access', 'speed', 'kev'];

function readQuery() {
  const p = new URLSearchParams(location.search);
  const f = {};
  for (const k of FILTER_KEYS) f[k] = p.get(k) ?? '';
  f.kev = f.kev === '1';
  return f;
}

function writeQuery(f) {
  const p = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    if (k === 'kev') { if (f.kev) p.set('kev', '1'); }
    else if (f[k]) p.set(k, f[k]);
  }
  const qs = p.toString();
  history.replaceState(null, '', `${location.pathname}${qs ? `?${qs}` : ''}${location.hash}`);
}

function select(id, text, map, value, opts = {}) {
  const s = h('select', { id, name: id });
  s.append(h('option', { value: '' }, opts.all ?? 'Any'));
  for (const [k, v] of Object.entries(map)) {
    const o = h('option', { value: k }, (opts.short && v.short) || v.label);
    if (k === value) o.selected = true;
    s.append(o);
  }
  return h('div', { class: 'field' }, h('label', { for: id }, text), s);
}

function buildFilters(f, onChange) {
  const search = h('input', {
    type: 'search', id: 'f-q', name: 'q', value: f.q, autocomplete: 'off', spellcheck: 'false',
    placeholder: 'CVE id, name, vendor or product',
  });
  const kev = h('input', { type: 'checkbox', id: 'f-kev', name: 'kev' });
  kev.checked = f.kev;
  const form = h('form', { class: 'filters', role: 'search', 'aria-label': 'Filter CVEs', on: { submit: (e) => e.preventDefault() } },
    h('div', { class: 'field' }, h('label', { for: 'f-q' }, 'Search'), search),
    select('f-impact', 'Impact', IMPACT, f.impact),
    select('f-access', 'Who can reach it', ACCESS, f.access, { short: true }),
    select('f-speed', 'Time to exploit', TIME_TO_EXPLOIT, f.speed),
    h('div', { class: 'field field--check' }, kev, h('label', { for: 'f-kev' }, 'Actively exploited (KEV)')));
  const read = () => ({
    q: search.value.trim(),
    impact: form.querySelector('#f-impact').value,
    access: form.querySelector('#f-access').value,
    speed: form.querySelector('#f-speed').value,
    kev: kev.checked,
  });
  form.addEventListener('input', () => onChange(read()));
  form.addEventListener('change', () => onChange(read()));
  return { form, reset() { form.reset(); search.value = ''; onChange(read()); } };
}

async function main() {
  const app = document.getElementById('cve-list-app');
  const count = document.getElementById('cve-count');
  if (!app) return;
  let data;
  try {
    data = await fetchJSON(INDEX_URL);
  } catch {
    clear(app).append(h('p', { class: 'banner banner--error' },
      'Couldn’t load the CVE list. Try reloading. The raw data is at ', h('a', { href: INDEX_URL }, INDEX_URL), '.'));
    return;
  }
  const raw = (Array.isArray(data) ? data : (data.cves ?? [])).filter((e) => e && e.id && e.status !== 'retracted');
  const all = raw.map(normalizeEntry);

  clear(app);
  if (!all.length) {
    app.append(h('p', { class: 'empty' }, 'No CVEs are published yet. Everything is fine, probably.'));
    count.textContent = '';
    return;
  }

  // One block per CVE, built once so open blocks and answers survive filtering. Each body
  // (and the glossary) loads on first open; the collapsed head comes from the index entry.
  let glossaryPromise = null;
  const glossary = { then: (ok, fail) => (glossaryPromise ??= loadGlossary()).then(ok, fail) };
  const blocks = new Map(raw.map((e) => [e.id, cveBlock(e, {
    load: () => fetchJSON(safeUrl(e.json ?? `/cves/${e.id}.json`)),
    glossary, level: 3, linkId: true,
  })]));

  const list = h('div', { class: 'blocks' });
  const empty = h('div', { class: 'empty', hidden: true });
  let current = readQuery();
  const filters = buildFilters(current, update);
  empty.append(h('p', null, 'No CVEs match these filters.'),
    h('button', { type: 'button', class: 'btn btn--small', on: { click: () => filters.reset() } }, 'Clear filters'));
  app.append(filters.form, list, empty);

  function update(f) {
    current = f;
    writeQuery(f);
    const shown = filterEntries(all, f);
    clear(list).append(...shown.map((n) => blocks.get(n.id)));
    empty.hidden = shown.length > 0;
    list.hidden = shown.length === 0;
    count.textContent = shown.length === all.length
      ? `${all.length} CVE${all.length === 1 ? '' : 's'}`
      : `${shown.length} of ${all.length} CVEs`;
  }
  update(current);
  installReveal();
  // /#CVE-2021-44228 opens that block.
  const target = decodeURIComponent(location.hash.slice(1));
  if (blocks.has(target)) { blocks.get(target).openBlock(); blocks.get(target).scrollIntoView(); }
}

if (typeof document !== 'undefined') main();
