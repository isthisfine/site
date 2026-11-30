// Spec conformance for the browser modules (PLAN.md §14: site/assets/js/engine.js and markup.js are the
// only engine and parser). Markup is checked against a table worked out by hand from schema/README.md §3.2;
// the engine against qa's own oracle on seeded random records. Fixed seeds, so failures reproduce.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { importIfExists, cveRecords } from './helpers.mjs';
import { refEvaluate, refVisible } from './oracle.mjs';

const feMarkup = await importIfExists('site/assets/js/markup.js');
const feEngine = await importIfExists('site/assets/js/engine.js');

/** Small deterministic PRNG (mulberry32). */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---- mini-markup --------------------------------------------------------------------------------
// Canonical AST: [[node]] per paragraph; node = ['t', text] | ['c', text] | ['r', id] | ['g', id, shown|null] | ['b', [nodes]]
function mergeText(nodes) {
  const out = [];
  for (const n of nodes) {
    if (n[0] === 't' && out.at(-1)?.[0] === 't') out.at(-1)[1] += n[1];
    else out.push(n);
  }
  return out.filter((n) => !(n[0] === 't' && n[1] === ''));
}
function canonFrontend(ast) {
  const node = (n) => {
    switch (n.type) {
      case 'text': return ['t', n.value];
      case 'code': return ['c', n.value];
      case 'ref': return ['r', n.id];
      case 'term': return ['g', n.id, n.text ?? null];
      case 'strong': return ['b', mergeText(n.children.map(node))];
      default: throw new Error(`frontend node type ${n.type}`);
    }
  };
  return ast.map((p) => mergeText(p.children.map(node)));
}
const FRAGMENTS = ['**', '*', '`', '``', 'a', 'b c', ' ', '\n', '\n\n', '\n \n', '[[ref:nvd]]', '[[ref:', ']]', '[[ref:x-y]]',
  '{{term:rce}}', '{{term:rce|shown}}', '{{term:', '}}', '|', '<img onerror=x>', '&amp;', '{{term:rce|a**b}}', '[[ref:NVD]]',
  '{{term:rce|  }}', '`a**b`', 'x.y', '\t', '\r\n'];

function randomMarkup(next, len) {
  let s = '';
  for (let i = 0; i < len; i++) s += FRAGMENTS[Math.floor(next() * FRAGMENTS.length)];
  return s;
}

// [input, expected canonical AST] per schema/README.md §3.2 (bold pairing, code before refs/terms, lower-case ids,
// whitespace-only shown text counts as absent, no newline inside code).
const SPEC_TABLE = [
  ["plain",[[["t","plain"]]]],
  ["**bold**",[[["b",[["t","bold"]]]]]],
  ["**a** and **b**",[[["b",[["t","a"]]],["t"," and "],["b",[["t","b"]]]]]],
  ["****",[[["t","****"]]]],
  ["** **",[[["b",[["t"," "]]]]]],
  ["**unclosed",[[["t","**unclosed"]]]],
  ["a **b** c **d",[[["t","a "],["b",[["t","b"]]],["t"," c **d"]]]],
  ["`code`",[[["c","code"]]]],
  ["``",[[["t","``"]]]],
  ["`a**b`",[[["c","a**b"]]]],
  ["**x `y**z` w**",[[["b",[["t","x "],["c","y**z"],["t"," w"]]]]]],
  ["[[ref:nvd]]",[[["r","nvd"]]]],
  ["**see [[ref:nvd]]**",[[["b",[["t","see "],["r","nvd"]]]]]],
  ["{{term:rce}}",[[["g","rce",null]]]],
  ["{{term:rce|shown text}}",[[["g","rce","shown text"]]]],
  ["p1\n\np2",[[["t","p1"]],[["t","p2"]]]],
  ["p1\n \t\np2",[[["t","p1"]],[["t","p2"]]]],
  ["line\nbreak",[[["t","line\nbreak"]]]],
  ["<img src=x onerror=alert(1)>",[[["t","<img src=x onerror=alert(1)>"]]]],
  ["`a\nb`",[[["t","`a\nb`"]]]],
  ["{{term:rce|  }}",[[["g","rce",null]]]],
  ["**x {{term:rce|a**b}} y**",[[["b",[["t","x "],["g","rce","a**b"],["t"," y"]]]]]],
  ["[[ref:NVD]]",[[["t","[[ref:NVD]]"]]]],
  ["[[ref:a_b]]",[[["t","[[ref:a_b]]"]]]],
  ["{{term:a.b}}",[[["t","{{term:a.b}}"]]]],
  ["[[ref:nvd]",[[["t","[[ref:nvd]"]]]],
  ["{{term:rce}",[[["t","{{term:rce}"]]]],
  ["**a**b**",[[["b",[["t","a"]]],["t","b**"]]]],
];

test('frontend markup parser follows schema/README.md §3.2 on the spec table', { skip: !feMarkup && 'needs site/assets/js/markup.js' }, () => {
  const diffs = [];
  for (const [input, want] of SPEC_TABLE) {
    const got = canonFrontend(feMarkup.mod.parse(input));
    if (JSON.stringify(got) !== JSON.stringify(want)) diffs.push(`${JSON.stringify(input)}\n      got:  ${JSON.stringify(got)}\n      want: ${JSON.stringify(want)}`);
  }
  assert.equal(diffs.length, 0, `\n  ${diffs.join('\n  ')}`);
});

test('frontend markup parser: 3,000 random inputs (seed 1) never throw, stay fast, and keep every literal character',
  { skip: !feMarkup && 'needs site/assets/js/markup.js' }, () => {
    const next = rng(1);
    const flat = (nodes) => nodes.map((n) => (n[0] === 'b' ? flat(n[1]) : n[0] === 't' || n[0] === 'c' ? n[1] : '')).join('');
    for (let i = 0; i < 3000; i++) {
      const input = randomMarkup(next, 1 + Math.floor(next() * 12));
      const t0 = performance.now();
      const ast = canonFrontend(feMarkup.mod.parse(input));
      assert.ok(performance.now() - t0 < 50, `#${i} slow on ${JSON.stringify(input)}`);
      // Every '<' and '&' in the input survives as literal text or code (nothing is interpreted as HTML).
      const text = ast.map(flat).join('');
      for (const ch of ['<', '&']) {
        const count = (s) => s.split(ch).length - 1;
        const inTokens = (input.match(/\{\{term:[^}]*\}\}/g) || []).join('');
        assert.ok(count(text) >= count(input) - count(inTokens), `#${i} lost a literal ${ch} in ${JSON.stringify(input)}`);
      }
    }
  });

// ---- questionnaire engine -----------------------------------------------------------------------
const verdictOf = (r) => {
  if (!r) return null;
  if (typeof r.verdict === 'string') return r.complete === false ? null : r.verdict;
  return r.verdict?.verdict ?? null;
};

/** A random valid record: N questions, showIf only looking backwards, rules ending in "always". */
function randomRecord(next) {
  const pick = (arr) => arr[Math.floor(next() * arr.length)];
  const n = 2 + Math.floor(next() * 4);
  const questions = [];
  const values = (q) => [...q.options.map((o) => o.value), ...(q.allowUnknown === false ? [] : ['unknown'])];
  const cond = (pool, depth) => {
    const q = pick(pool);
    const r = next();
    if (depth > 1 || r < 0.35) return { q: q.id, is: pick(values(q)) };
    if (r < 0.5) return { q: q.id, in: [...new Set([pick(values(q)), pick(values(q))])] };
    if (r < 0.6) return { answered: q.id };
    if (r < 0.75) return { all: [cond(pool, depth + 1), cond(pool, depth + 1)] };
    if (r < 0.9) return { any: [cond(pool, depth + 1), cond(pool, depth + 1)] };
    return { not: cond(pool, depth + 1) };
  };
  for (let i = 0; i < n; i++) {
    const k = 2 + Math.floor(next() * 2);
    const q = { id: `q${i}`, prompt: `Q${i}?`, options: Array.from({ length: k }, (_, j) => ({ value: `v${j}`, label: `V${j}` })),
      howWouldIKnow: '-', agentHint: '-', showIf: i === 0 || next() < 0.5 ? null : cond(questions, 0) };
    if (next() < 0.2) q.allowUnknown = false;
    questions.push(q);
  }
  const verdicts = ['fine', 'remediate', 'likely-affected', 'not-enough-info'];
  const rules = Array.from({ length: 1 + Math.floor(next() * 4) }, () => ({ when: cond(questions, 0), verdict: pick(verdicts), message: '' }));
  rules.push({ when: 'always', verdict: 'not-enough-info', message: '' });
  return { questions, verdictRules: rules };
}

function* answerSets(record, next, count) {
  const values = (q) => [...q.options.map((o) => o.value), ...(q.allowUnknown === false ? [] : ['unknown'])];
  for (let i = 0; i < count; i++) {
    const a = {};
    for (const q of record.questions) {
      const r = next();
      if (r < 0.1) continue;                 // unanswered
      if (r < 0.13) { a[q.id] = 'bogus'; continue; } // invalid value
      a[q.id] = values(q)[Math.floor(next() * values(q).length)];
    }
    yield a;
  }
}

test('frontend engine and qa oracle agree on 300 random records (seed 7)',
  { skip: !feEngine && 'needs site/assets/js/engine.js' }, () => {
    const next = rng(7);
    const diffs = [];
    for (let i = 0; i < 300 && diffs.length < 5; i++) {
      const record = randomRecord(next);
      for (const answers of answerSets(record, next, 40)) {
        const fe = verdictOf(feEngine.mod.evaluate(record, answers));
        // README §2.2: an invalid value counts as no answer, so drop it before asking the oracle.
        const clean = Object.fromEntries(Object.entries(answers).filter(([, v]) => v !== 'bogus'));
        const qa = refEvaluate(record, clean).verdict;
        if (fe !== qa) {
          diffs.push(`record #${i} answers ${JSON.stringify(answers)}: frontend=${fe} qa=${qa}\n      ${JSON.stringify(record)}`);
          break;
        }
      }
    }
    assert.equal(diffs.length, 0, `\n  ${diffs.join('\n  ')}`);
  });

test('frontend engine and qa oracle agree on visibility for every real testCase',
  { skip: (!feEngine && 'engine missing') || (cveRecords().length === 0 && 'no records yet (D4)') }, () => {
    for (const { record } of cveRecords()) {
      for (const tc of record.testCases ?? []) {
        assert.deepEqual(feEngine.mod.settle(record.questions, tc.answers).visible, refVisible(record.questions, tc.answers).visible, `${record.id} ${JSON.stringify(tc.answers)}`);
      }
    }
  });
