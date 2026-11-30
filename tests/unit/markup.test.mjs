// Mini-markup parser tests (PLAN.md §4.6, §2 rule 5), including hostile input.
// Runs in Node against a tiny fake document, so it also proves the renderer never builds HTML strings.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { importIfExists, pick, rel } from './helpers.mjs';

const loaded = await importIfExists('site/assets/js/markup.js', 'site/assets/js/minimarkup.js', 'site/assets/js/mini-markup.js', 'site/assets/js/text.js');
const SKIP = !loaded && 'mini-markup parser not written yet (F2)';

// ---- fake DOM: only the APIs the renderer is allowed to use --------------------------------------
const ALLOWED_TAGS = new Set(['p', 'strong', 'b', 'code', 'a', 'span', 'sup', 'button', 'abbr', 'dfn', 'em', 'br']);
class FakeNode {
  constructor(type, name, doc) { this.nodeType = type; this.nodeName = name; this.childNodes = []; this.ownerDocument = doc; this.parentNode = null; }
  appendChild(n) {
    if (n.nodeType === 11) { for (const c of [...n.childNodes]) this.appendChild(c); n.childNodes = []; return n; }
    n.parentNode = this; this.childNodes.push(n); return n;
  }
  append(...ns) { for (const n of ns) this.appendChild(typeof n === 'string' ? this.ownerDocument.createTextNode(n) : n); }
  replaceChildren(...ns) { this.childNodes = []; this.append(...ns); }
  get firstChild() { return this.childNodes[0] ?? null; }
  get lastChild() { return this.childNodes.at(-1) ?? null; }
  get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
  get textContent() { return this.nodeType === 3 ? this.data : this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) {
    if (this.nodeType === 3) { this.data = String(v); return; }
    this.childNodes = [];
    if (v !== '' && v != null) this.appendChild(this.ownerDocument.createTextNode(String(v)));
  }
}
class FakeElement extends FakeNode {
  constructor(tag, doc) { super(1, tag.toUpperCase(), doc); this.tagName = tag.toUpperCase(); this.attributes = new Map(); this.dataset = {}; this.classList = new Set(); }
  setAttribute(k, v) { this.attributes.set(String(k).toLowerCase(), String(v)); }
  getAttribute(k) { return this.attributes.get(String(k).toLowerCase()) ?? null; }
  hasAttribute(k) { return this.attributes.has(String(k).toLowerCase()); }
  removeAttribute(k) { this.attributes.delete(String(k).toLowerCase()); }
  addEventListener() {}
  set className(v) { this.setAttribute('class', v); } get className() { return this.getAttribute('class') ?? ''; }
  set href(v) { this.setAttribute('href', v); } get href() { return this.getAttribute('href'); }
  set target(v) { this.setAttribute('target', v); } get target() { return this.getAttribute('target'); }
  set rel(v) { this.setAttribute('rel', v); } get rel() { return this.getAttribute('rel'); }
  set id(v) { this.setAttribute('id', v); } get id() { return this.getAttribute('id') ?? ''; }
  set title(v) { this.setAttribute('title', v); } get title() { return this.getAttribute('title') ?? ''; }
  set type(v) { this.setAttribute('type', v); } get type() { return this.getAttribute('type'); }
  // Any HTML-string API is a test failure.
  set innerHTML(_) { throw new Error('renderer used innerHTML'); }
  set outerHTML(_) { throw new Error('renderer used outerHTML'); }
  insertAdjacentHTML() { throw new Error('renderer used insertAdjacentHTML'); }
}
function makeDocument() {
  const doc = {
    createElement: (t) => new FakeElement(t, doc),
    createTextNode: (s) => { const n = new FakeNode(3, '#text', doc); n.data = String(s); return n; },
    createDocumentFragment: () => new FakeNode(11, '#document-fragment', doc),
    write() { throw new Error('renderer used document.write'); },
    getElementById: () => null,
  };
  return doc;
}
function* elements(node) {
  for (const c of node.childNodes ?? []) { if (c.nodeType === 1) { yield c; yield* elements(c); } }
}

// ---- fixtures ------------------------------------------------------------------------------------
const references = [
  { id: 'nvd', kind: 'nvd', title: 'NVD CVE-2024-6387', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-6387' },
  { id: 'evil', kind: 'research', title: 'Evil', url: 'javascript:alert(1)' },
  { id: 'data', kind: 'research', title: 'Data', url: 'data:text/html,<script>alert(1)</script>' },
  { id: 'plain', kind: 'research', title: 'Plain http', url: 'http://example.com/' },
];
const glossary = [
  { id: 'rce', term: 'RCE', aliases: ['remote code execution'], short: 'Running code remotely.', long: 'Longer.', learnMore: '/learn/impact/' },
  { id: 'cvss', term: 'CVSS', aliases: [], short: 'A <b>score</b>.', long: 'Longer.', learnMore: null },
];

let render;
// The page passes refs as a Map id -> { n, title } (citation numbers) and a `term` callback.
const refsMap = new Map(references.map((r, i) => [r.id, { n: i + 1, title: r.title, url: r.url }]));
function setup() {
  const mod = loaded.mod;
  const fn = pick(mod, 'render', 'renderMarkup', 'markupToNodes', 'toNodes');
  assert.ok(fn, `${rel(loaded.path)}: no render export found (tell qa its name)`);
  return (text, extra = {}) => {
    const doc = makeDocument();
    // A term callback like the page's: builds a button with text only.
    const term = (id, shown) => {
      const g = glossary.find((x) => x.id === id);
      if (!g) return null;
      const b = doc.createElement('button');
      b.setAttribute('type', 'button');
      b.className = 'term';
      b.textContent = shown ?? g.term;
      return b;
    };
    const out = fn(text, { doc, document: doc, refs: refsMap, term, ...extra });
    const root = doc.createElement('div');
    if (out == null) throw new Error('render returned nothing');
    if (typeof out === 'string') throw new Error('render returned a string, not nodes');
    if (Array.isArray(out)) out.forEach((n) => root.appendChild(n));
    else root.appendChild(out);
    return root;
  };
}

function assertSafe(root, label) {
  for (const el of elements(root)) {
    const tag = el.tagName.toLowerCase();
    assert.ok(ALLOWED_TAGS.has(tag), `${label}: produced <${tag}>`);
    for (const [k, v] of el.attributes) {
      assert.ok(!k.startsWith('on'), `${label}: produced ${k} attribute`);
      assert.notEqual(k, 'style', `${label}: produced style attribute`);
      assert.notEqual(k, 'srcdoc', `${label}: produced srcdoc`);
      if (k === 'href') {
        assert.ok(/^(https:\/\/|#|\/(?!\/))/.test(v), `${label}: unsafe href ${v}`);
        if (v.startsWith('https://')) {
          assert.equal(el.getAttribute('target'), '_blank', `${label}: external link without target=_blank`);
          const relv = (el.getAttribute('rel') ?? '').split(/\s+/);
          assert.ok(relv.includes('noopener') && relv.includes('noreferrer'), `${label}: external link rel=${el.getAttribute('rel')}`);
        }
      }
    }
  }
}

test('markup module is importable in Node without a DOM', { skip: SKIP }, () => {
  assert.equal(typeof globalThis.document, 'undefined');
  render = setup();
});

test('plain text renders literally', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('Nothing special here.');
  assert.equal(r.textContent, 'Nothing special here.');
});

test('**bold** and `code`', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('A **bold** move and `uname -r` here.');
  const els = [...elements(r)];
  const strong = els.find((e) => ['STRONG', 'B'].includes(e.tagName));
  const code = els.find((e) => e.tagName === 'CODE');
  assert.equal(strong?.textContent, 'bold');
  assert.equal(code?.textContent, 'uname -r');
  assert.match(r.textContent, /^A bold move and uname -r here\.$/);
});

test('code spans are literal: no bold, refs or terms inside', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('`**not bold** [[ref:nvd]] {{term:rce}}`');
  const code = [...elements(r)].find((e) => e.tagName === 'CODE');
  assert.equal(code?.textContent, '**not bold** [[ref:nvd]] {{term:rce}}');
  assert.equal([...elements(code)].length, 0, 'no elements inside code');
});

test('blank line starts a new paragraph; single newline does not', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('First para\nstill first.\n\nSecond para.');
  const ps = [...elements(r)].filter((e) => e.tagName === 'P');
  assert.equal(ps.length, 2, 'two <p>');
  assert.match(ps[0].textContent, /First para\s+still first\./);
  assert.equal(ps[1].textContent, 'Second para.');
});

test('[[ref:id]] becomes a citation link to that reference', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('Claim. [[ref:nvd]]');
  assertSafe(r, 'ref');
  const a = [...elements(r)].find((e) => e.tagName === 'A');
  assert.ok(a, 'a link was rendered');
  const href = a.getAttribute('href');
  assert.ok(href === 'https://nvd.nist.gov/vuln/detail/CVE-2024-6387' || href === '#ref-nvd', `href=${href}`);
  assert.ok(!r.textContent.includes('[[ref:'), 'marker not left in text');
});

test('{{term:id}} and {{term:id|shown}} become glossary triggers with the right text', { skip: SKIP }, () => {
  render ??= setup();
  const r1 = render('This is {{term:rce}}.');
  assert.match(r1.textContent, /This is RCE\./);
  const r2 = render('This is {{term:rce|running code}}.');
  assert.match(r2.textContent, /This is running code\./);
  assertSafe(r1, 'term'); assertSafe(r2, 'term|shown');
});

const HOSTILE = [
  '<img src=x onerror=alert(1)>',
  '<script>alert(1)</script>',
  '<a href="javascript:alert(1)">x</a>',
  '"><svg onload=alert(1)>',
  '<iframe srcdoc="<script>alert(1)</script>">',
  '&lt;b&gt;entity&lt;/b&gt; &amp; &#60;',
  '[[ref:evil]]', '[[ref:data]]', '[[ref:plain]]',
  '[[ref:javascript:alert(1)]]', '[[ref:]]', '[[ref:missing]]', '[[ref:nvd" onclick="x]]',
  '{{term:missing}}', '{{term:rce|<img src=x onerror=alert(1)>}}', '{{term:"><b>x</b>}}', '{{term:}}',
  '**unclosed bold', '`unclosed code', '** **', '****', '``', '**`mixed**`', '***triple***',
  '[[ref:nvd]', '{{term:rce}', '[[ [[ref:nvd]] ]]', '{{term:rce|}}',
  '\u0000​‮ reversed', 'a'.repeat(20000), '**'.repeat(5000), '[[ref:'.repeat(2000),
  '__proto__ {{term:__proto__}} [[ref:__proto__]] {{term:constructor}} [[ref:toString]]',
];

test('hostile input never produces elements, attributes or URLs outside the allowlist', { skip: SKIP }, () => {
  render ??= setup();
  for (const input of HOSTILE) {
    const label = JSON.stringify(input.slice(0, 60));
    const t0 = Date.now();
    const r = render(input);
    assert.ok(Date.now() - t0 < 500, `${label}: took ${Date.now() - t0} ms (catastrophic backtracking?)`);
    assertSafe(r, label);
  }
});

test('angle brackets and entities render as literal text', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('<img src=x onerror=alert(1)> and &lt;b&gt;');
  assert.equal([...elements(r)].filter((e) => e.tagName !== 'P').length, 0, 'no elements created');
  assert.ok(r.textContent.includes('<img src=x onerror=alert(1)>'), 'tag shown literally');
  assert.ok(r.textContent.includes('&lt;b&gt;'), 'entities not decoded');
});

test('references with non-https URLs never become hrefs', { skip: SKIP }, () => {
  render ??= setup();
  for (const id of ['evil', 'data', 'plain']) {
    const r = render(`x [[ref:${id}]]`);
    for (const el of elements(r)) {
      const href = el.getAttribute('href');
      if (href) assert.ok(!/^(javascript|data|http):/i.test(href), `ref:${id} produced href=${href}`);
    }
  }
});

test('unknown ref and term ids degrade to text, not broken links', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('a [[ref:missing]] b {{term:missing|shown}} c');
  assertSafe(r, 'missing');
  for (const el of elements(r)) assert.notEqual(el.getAttribute('href'), '#ref-missing', 'link to a missing reference');
  assert.ok(!r.textContent.includes('undefined'), `rendered "undefined": ${r.textContent}`);
});

test('glossary text from data is never parsed as HTML', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('{{term:cvss}}');
  assertSafe(r, 'glossary short with <b>');
  // If the renderer inlines the short definition, it must be text.
  for (const el of elements(r)) assert.notEqual(el.tagName, 'B', 'glossary <b> became an element');
});

test('a pure parse function, if exported, returns data (no nodes, no HTML)', { skip: SKIP }, () => {
  const parse = pick(loaded.mod, 'parseMarkup', 'parse', 'tokenize');
  if (!parse) return;
  const ast = parse('**b** `c` [[ref:nvd]] {{term:rce|x}} <img onerror=1>');
  const json = JSON.stringify(ast);
  assert.ok(json.includes('<img onerror=1>'), 'literal text preserved');
  assert.ok(!/<(strong|code|a)\b/.test(json), 'parser produced HTML strings');
});

test('without a term callback, {{term:id|shown}} renders the shown text as plain text', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('{{term:rce|running code}} and {{term:rce}}', { term: undefined });
  assert.equal([...elements(r)].filter((e) => e.tagName !== 'P').length, 0);
  assert.match(r.textContent, /^running code and \S+$/);
});

test('inline mode renders no <p> wrappers', { skip: SKIP }, () => {
  render ??= setup();
  const r = render('One.\n\nTwo **b**.', { inline: true });
  assert.equal([...elements(r)].filter((e) => e.tagName === 'P').length, 0);
  assert.match(r.textContent, /One\. Two b\./);
});

test('citedRefs and toPlainText, if exported, agree with the parser', { skip: SKIP }, () => {
  const cited = pick(loaded.mod, 'citedRefs');
  const plain = pick(loaded.mod, 'toPlainText');
  if (cited) assert.deepEqual(cited('a [[ref:x]] **b [[ref:y]]** `[[ref:z]]` [[ref:x]]'), ['x', 'y']);
  if (plain) assert.equal(plain('**Bold** `code` [[ref:x]] <b>').replace(/\s+/g, ' '), 'Bold code <b>');
});

const dom = await importIfExists('site/assets/js/dom.js');
test('safeUrl only lets http(s) and same-site paths through', { skip: !dom && 'dom.js not written yet' }, () => {
  const safeUrl = pick(dom.mod, 'safeUrl');
  assert.ok(safeUrl);
  for (const bad of ['javascript:alert(1)', ' JavaScript:alert(1)', 'java\tscript:alert(1)', 'data:text/html,x', 'vbscript:x',
    '//evil.example/x', '\\\\evil.example', 'file:///etc/passwd', 'blob:https://x/y', '']) {
    assert.equal(safeUrl(bad), '#', `safeUrl(${JSON.stringify(bad)})`);
  }
  for (const good of ['https://nvd.nist.gov/vuln/detail/CVE-2024-6387', '/learn/impact/', '#ref-nvd']) {
    assert.equal(safeUrl(good), good);
  }
});
