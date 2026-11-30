// HTML/XML string helpers for the generator. Every value from data/ goes through
// escapeHtml/escapeXml; the only markup produced from data is the allowlisted
// mini-markup (PLAN.md §4.6), rendered here for the static (no-JS) parts of pages.

// Every attribute in the templates is double-quoted, so `'` is safe in text and attributes.
const HTML_ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };
export const escapeHtml = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => HTML_ESC[c]);
export const escapeXml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => HTML_ESC[c]).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');

/** Tagged template that escapes interpolations unless wrapped with raw(). Arrays are joined. */
export function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => {
    out += render(v) + strings[i + 1];
  });
  return raw(out);
}
function render(v) {
  if (v === null || v === undefined || v === false) return '';
  if (Array.isArray(v)) return v.map(render).join('');
  if (v instanceof Raw) return v.value;
  return escapeHtml(v);
}
class Raw {
  constructor(value) {
    this.value = value;
  }
  toString() {
    return this.value;
  }
}
export const raw = (s) => new Raw(String(s));

/** Only https: URLs from data/ ever become links (defense in depth; the schema already requires https). */
export function safeHref(url) {
  return typeof url === 'string' && /^https:\/\/[^\s"<>]+$/.test(url) ? url : null;
}

const TOKEN_RE = /\*\*([\s\S]+?)\*\*|`([^`\n]+)`|\[\[ref:([a-z0-9-]+)\]\]|\{\{term:([a-z0-9-]+)(?:\|([^}]*))?\}\}/g;

/**
 * Mini-markup → plain text (for <title>, meta descriptions, feeds).
 * Citations are dropped; terms become their shown text (or the glossary term).
 */
export function markupToText(text, { glossary = new Map() } = {}) {
  return String(text ?? '')
    .replace(TOKEN_RE, (m, bold, code, ref, term, shown) => {
      if (bold !== undefined) return markupToText(bold, { glossary });
      if (code !== undefined) return code;
      if (ref !== undefined) return '';
      return shown ?? glossary.get(term)?.term ?? term;
    })
    .replace(/[ \t]+([.,;:!?])/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Mini-markup → safe HTML. Paragraphs become <p>; **bold** → <strong>; `code` → <code>;
 * [[ref:id]] → a numbered external citation link; {{term:id|text}} → its text.
 */
export function markupToHtml(text, { references = [], glossary = new Map(), paragraphs = true } = {}) {
  const refIndex = new Map(references.map((r, i) => [r.id, { n: i + 1, ref: r }]));
  const inline = (s) => {
    let out = '';
    let last = 0;
    for (const m of s.matchAll(TOKEN_RE)) {
      out += escapeHtml(s.slice(last, m.index));
      last = m.index + m[0].length;
      const [, bold, code, ref, term, shown] = m;
      if (bold !== undefined) out += `<strong>${inline(bold)}</strong>`;
      else if (code !== undefined) out += `<code>${escapeHtml(code)}</code>`;
      else if (ref !== undefined) {
        const hit = refIndex.get(ref);
        out += hit && safeHref(hit.ref.url)
          ? `<a class="cite" href="${escapeHtml(hit.ref.url)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(hit.ref.title)}">[${hit.n}]</a>`
          : '';
      } else out += escapeHtml(shown ?? glossary.get(term)?.term ?? term);
    }
    return out + escapeHtml(s.slice(last));
  };
  const paras = String(text ?? '')
    .split(/\n[ \t]*\n/)
    .map((p) => p.trim().replace(/\s*\n\s*/g, ' '))
    .filter(Boolean);
  if (!paragraphs) return raw(paras.map(inline).join(' '));
  return raw(paras.map((p) => `<p>${inline(p)}</p>`).join('\n'));
}

/** Truncate plain text at a word boundary, adding an ellipsis. */
export function truncate(text, max) {
  const s = String(text ?? '').trim();
  if (s.length <= max) return s;
  const cut = s.slice(0, max - 1);
  const sp = cut.lastIndexOf(' ');
  return `${(sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s.,;:]+$/, '')}…`;
}
