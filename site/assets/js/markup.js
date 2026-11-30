// Mini-markup (PLAN.md §4.6): **bold**, `code`, [[ref:id]], {{term:id}} or
// {{term:id|shown text}}, and a blank line for a new paragraph.
// Everything else, including "<", is literal text.
//
// parse() is pure (an AST of plain objects) so Node tests can use it.
// render() builds DOM nodes with createElement/createTextNode only.

// Follows schema/README.md §3.2 exactly (the normative algorithm).
const REF_RE = /^\[\[ref:([a-z0-9]+(?:-[a-z0-9]+)*)\]\]/;
const TERM_RE = /^\{\{term:([a-z0-9]+(?:-[a-z0-9]+)*)(?:\|([^{}|\n]+))?\}\}/;

// AST:
export function parse(input) {
  return String(input ?? '')
    .replace(/\r\n/g, '\n')
    .split(/\n[ \t]*\n/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => ({ type: 'p', children: parseInline(p) }));
}

// One paragraph's inline nodes: flat scan, then pair ** marks left to right.
export function parseInline(input) {
  return pairBold(scan(String(input ?? '')));
}

function scan(s) {
  const out = [];
  let text = '';
  const flush = () => { if (text) out.push({ type: 'text', value: text }); text = ''; };
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '`') {
      const end = s.indexOf('`', i + 1);
      if (end > i + 1 && !s.slice(i + 1, end).includes('\n')) {
        flush();
        out.push({ type: 'code', value: s.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    } else if (ch === '[' && s.startsWith('[[', i)) {
      const m = REF_RE.exec(s.slice(i));
      if (m) {
        flush();
        out.push({ type: 'ref', id: m[1], raw: m[0] });
        i += m[0].length;
        continue;
      }
    } else if (ch === '{' && s.startsWith('{{', i)) {
      const m = TERM_RE.exec(s.slice(i));
      if (m) {
        flush();
        const shown = m[2] !== undefined && m[2].trim() !== '' ? m[2].trim() : null;
        out.push({ type: 'term', id: m[1], text: shown, raw: m[0] });
        i += m[0].length;
        continue;
      }
    } else if (ch === '*' && s[i + 1] === '*') {
      flush();
      out.push({ type: 'mark' });
      i += 2;
      continue;
    }
    text += ch;
    i++;
  }
  flush();
  return out;
}

function mergeText(nodes) {
  const out = [];
  for (const n of nodes) {
    const last = out[out.length - 1];
    if (n.type === 'text' && last?.type === 'text') last.value += n.value;
    else out.push({ ...n });
  }
  return out;
}

// 1st mark pairs with 2nd, 3rd with 4th… An empty pair is literal "****";
// a final unpaired mark is literal "**". Bold never nests.
function pairBold(tokens) {
  const marks = [];
  tokens.forEach((t, i) => { if (t.type === 'mark') marks.push(i); });
  const pairs = new Map();
  for (let k = 0; k + 1 < marks.length; k += 2) pairs.set(marks[k], marks[k + 1]);
  const out = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== 'mark') { out.push(t); continue; }
    if (pairs.has(i)) {
      const end = pairs.get(i);
      const children = tokens.slice(i + 1, end);
      out.push(children.length ? { type: 'strong', children: mergeText(children) } : { type: 'text', value: '****' });
      i = end;
    } else {
      out.push({ type: 'text', value: '**' });
    }
  }
  return mergeText(out);
}

// Plain-text version: markup removed, terms shown as their text, refs dropped.
export function toPlainText(input, { terms } = {}) {
  const walk = (nodes) => nodes.map((n) => {
    switch (n.type) {
      case 'text': case 'code': return n.value;
      case 'strong': return walk(n.children);
      case 'term': return n.text ?? terms?.get?.(n.id)?.term ?? n.id;
      default: return '';
    }
  }).join('');
  return parse(input).map((p) => walk(p.children).replace(/\s+([.,;:!?])/g, '$1').trim()).join('\n\n');
}

// Ids cited with [[ref:id]] anywhere in the text, in order of first use.
export function citedRefs(input) {
  const ids = [];
  const walk = (nodes) => {
    for (const n of nodes) {
      if (n.type === 'ref' && !ids.includes(n.id)) ids.push(n.id);
      if (n.type === 'strong') walk(n.children);
    }
  };
  for (const p of parse(input)) walk(p.children);
  return ids;
}

// Render to a DocumentFragment. ctx: { doc, inline, refs: Map id->{n,title}, refPrefix, term(id, shown, raw) }.
export function render(input, ctx = {}) {
  const doc = ctx.doc ?? document;
  const frag = doc.createDocumentFragment();
  const blocks = parse(input);
  if (ctx.inline) {
    blocks.forEach((b, i) => {
      if (i) frag.append(doc.createTextNode(' '));
      renderInline(b.children, frag, doc, ctx);
    });
    return frag;
  }
  for (const b of blocks) {
    const p = doc.createElement('p');
    renderInline(b.children, p, doc, ctx);
    frag.append(p);
  }
  return frag;
}

function renderInline(nodes, parent, doc, ctx) {
  for (const n of nodes) {
    switch (n.type) {
      case 'text':
        parent.append(doc.createTextNode(n.value));
        break;
      case 'code': {
        const el = doc.createElement('code');
        el.textContent = n.value;
        parent.append(el);
        break;
      }
      case 'strong': {
        const el = doc.createElement('strong');
        renderInline(n.children, el, doc, ctx);
        parent.append(el);
        break;
      }
      case 'ref': {
        const ref = ctx.refs?.get?.(n.id);
        if (!ref) {
          parent.append(doc.createTextNode(n.raw ?? `[[ref:${n.id}]]`));
          break;
        }
        const a = doc.createElement('a');
        a.className = 'cite';
        a.href = `#${ctx.refPrefix ?? ''}ref-${n.id}`;
        a.textContent = `[${ref.n}]`;
        a.setAttribute('aria-label', `Source ${ref.n}: ${ref.title ?? n.id}`);
        parent.append(a);
        break;
      }
      case 'term': {
        const node = ctx.term ? ctx.term(n.id, n.text, n.raw) : null;
        parent.append(node ?? doc.createTextNode(n.text ?? n.id));
        break;
      }
      default:
        break;
    }
  }
}
