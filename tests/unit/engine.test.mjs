// Questionnaire engine tests (PLAN.md §4.4). Driven by every record's testCases, plus a
// differential check against an independent reference implementation written here from the plan.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { importIfExists, pick, cveRecords, rel } from './helpers.mjs';
import { refVisible, refEvaluate, optionValues } from './oracle.mjs';

const ENGINE_CANDIDATES = [
  'site/assets/js/engine.js', 'site/assets/js/questionnaire.js', 'site/assets/js/rules.js',
  'site/assets/js/questionnaire-engine.js',
];
const loaded = await importIfExists(...ENGINE_CANDIDATES);
const SKIP = !loaded && 'questionnaire engine not written yet (F3)';
const records = cveRecords();
const VERDICTS = ['fine', 'remediate', 'likely-affected', 'not-enough-info'];

// ---- adapter over whatever frontend exports ------------------------------------------------------
function adapter(mod) {
  const evaluate = pick(mod, 'evaluate', 'evaluateRecord', 'computeVerdict', 'verdictFor', 'run');
  const visibleFn = pick(mod, 'settle', 'visibleQuestions', 'getVisibleQuestions', 'visible');
  const condFn = pick(mod, 'evalCondition', 'evaluateCondition', 'matches', 'test');
  return {
    evaluate, visibleFn, condFn,
    verdict(record, answers) {
      const r = evaluate(record, answers);
      const v = typeof r === 'string' ? r : r?.verdict ?? null;
      return v && typeof v === 'object' ? v.verdict : v;
    },
    visibleIds(record, answers) {
      const v = visibleFn(record.questions ?? record, answers, record);
      const list = Array.isArray(v) ? v : v?.visible ?? v?.questions;
      return list.map((q) => (typeof q === 'string' ? q : q.id));
    },
  };
}

test('engine module exports evaluate, visibleQuestions and a condition evaluator', { skip: SKIP }, () => {
  const a = adapter(loaded.mod);
  assert.ok(a.evaluate, `${rel(loaded.path)} exports no evaluate() (tell qa the real name)`);
  assert.ok(a.visibleFn, `${rel(loaded.path)} exports no visibleQuestions()`);
  assert.ok(a.condFn, `${rel(loaded.path)} exports no condition evaluator`);
});

test('engine module is pure: importable in Node with no DOM', { skip: SKIP }, () => {
  assert.equal(typeof globalThis.document, 'undefined');
  assert.ok(loaded.mod);
});

test('condition grammar matches the plan', { skip: SKIP }, () => {
  const { condFn } = adapter(loaded.mod);
  const ans = { a: 'yes', b: 'unknown', c: 'x' };
  const cases = [
    ['always', true],
    [{ q: 'a', is: 'yes' }, true], [{ q: 'a', is: 'no' }, false], [{ q: 'z', is: 'yes' }, false],
    [{ q: 'c', in: ['x', 'y'] }, true], [{ q: 'c', in: ['y'] }, false], [{ q: 'z', in: ['x'] }, false],
    [{ answered: 'b' }, true], [{ answered: 'z' }, false],
    [{ all: [{ q: 'a', is: 'yes' }, { q: 'c', is: 'x' }] }, true], [{ all: [{ q: 'a', is: 'yes' }, { q: 'c', is: 'y' }] }, false],
    [{ any: [{ q: 'a', is: 'no' }, { q: 'c', is: 'x' }] }, true], [{ any: [{ q: 'a', is: 'no' }] }, false],
    [{ not: { q: 'a', is: 'no' } }, true], [{ not: { answered: 'a' } }, false],
    [{ all: [] }, true], [{ any: [] }, false],
    [{ not: { any: [{ q: 'b', is: 'yes' }, { all: [{ answered: 'c' }, { q: 'a', in: ['yes'] }] }] } }, false],
    // "unknown" is an answer, but it never equals a real option value.
    [{ q: 'b', is: 'yes' }, false], [{ q: 'b', is: 'unknown' }, true],
  ];
  for (const [c, want] of cases) assert.equal(!!condFn(c, ans), want, `cond ${JSON.stringify(c)}`);
});

test('condition evaluator rejects malformed conditions instead of treating them as true', { skip: SKIP }, () => {
  const { condFn } = adapter(loaded.mod);
  for (const bad of [{}, { q: 'a' }, { foo: 1 }, 'sometimes', 42]) {
    let result;
    try { result = condFn(bad, { a: 'yes' }); } catch { continue; }
    assert.notEqual(result, true, `malformed ${JSON.stringify(bad)} evaluated to true`);
  }
});

const STARTING = ['CVE-2021-44228', 'CVE-2024-6387', 'CVE-2024-3094'];
const missingStarting = STARTING.filter((id) => !records.some((r) => r.record.id === id));
test('the three starting CVEs exist to drive the engine', { skip: missingStarting.length > 0 && `D4 in progress; missing ${missingStarting.join(', ')}` }, () => {
  assert.deepEqual(missingStarting, []);
});

for (const { path, record } of records) {
  const name = `${record.id ?? rel(path)}`;

  test(`${name}: every testCase is a real UI path and matches the reference engine`, { skip: false }, () => {
    assert.ok(Array.isArray(record.testCases) && record.testCases.length > 0, 'record has testCases');
    record.testCases.forEach((tc, i) => {
      const { visible, answers } = refVisible(record.questions, tc.answers);
      const hidden = Object.keys(tc.answers).filter((id) => !(id in answers));
      assert.deepEqual(hidden, [], `testCases[${i}] answers hidden or unknown questions: ${hidden.join(', ')}`);
      const missing = visible.filter((id) => tc.answers[id] === undefined);
      assert.deepEqual(missing, [], `testCases[${i}] leaves visible questions unanswered: ${missing.join(', ')}`);
      for (const [id, v] of Object.entries(tc.answers)) {
        const q = record.questions.find((x) => x.id === id);
        assert.ok(optionValues(q).includes(v), `testCases[${i}] answers ${id}=${v}, not an option`);
      }
      assert.ok(VERDICTS.includes(tc.expect), `testCases[${i}] expects unknown verdict ${tc.expect}`);
      assert.equal(refEvaluate(record, tc.answers).verdict, tc.expect, `testCases[${i}] per the reference engine`);
    });
  });

  test(`${name}: testCases cover every verdict the rules can reach, including an "unknown" path`, () => {
    const reachable = new Set();
    let explored = 0;
    // Exhaustive walk over visible-answer combinations (records are small; capped for safety).
    const walk = (answers, idx) => {
      if (explored > 200000) return;
      const { visible } = refVisible(record.questions, answers);
      const next = visible.find((id) => answers[id] === undefined);
      if (!next) { explored++; reachable.add(refEvaluate(record, answers).verdict); return; }
      const q = record.questions.find((x) => x.id === next);
      for (const v of optionValues(q)) walk({ ...answers, [next]: v }, idx + 1);
    };
    walk({}, 0);
    const covered = new Set(record.testCases.map((t) => t.expect));
    const uncovered = [...reachable].filter((v) => !covered.has(v));
    assert.deepEqual(uncovered, [], `reachable verdicts with no testCase: ${uncovered.join(', ')}`);
    const dead = record.verdictRules.slice(0, -1).filter((r) => !reachable.has(r.verdict));
    assert.deepEqual(dead.map((r) => r.verdict), [], 'rules whose verdict can never be reached');
    assert.ok(record.testCases.some((t) => Object.values(t.answers).includes('unknown')), 'at least one testCase answers "I don\'t know"');
  });

  test(`${name}: engine returns the expected verdict for every testCase`, { skip: SKIP }, () => {
    const a = adapter(loaded.mod);
    record.testCases.forEach((tc, i) => {
      assert.equal(a.verdict(record, tc.answers), tc.expect, `testCases[${i}] ${JSON.stringify(tc.answers)}`);
    });
  });

  test(`${name}: engine agrees with the reference engine on every reachable answer set`, { skip: SKIP }, () => {
    const a = adapter(loaded.mod);
    let n = 0;
    const walk = (answers) => {
      if (n > 20000) return;
      const { visible } = refVisible(record.questions, answers);
      const next = visible.find((id) => answers[id] === undefined);
      if (!next) {
        n++;
        assert.equal(a.verdict(record, answers), refEvaluate(record, answers).verdict, `answers ${JSON.stringify(answers)}`);
        return;
      }
      // Incomplete answers must not produce a verdict.
      const partial = a.verdict(record, answers);
      assert.ok(partial == null || partial === 'pending' || partial === 'incomplete',
        `incomplete answers ${JSON.stringify(answers)} produced verdict ${partial}`);
      const q = record.questions.find((x) => x.id === next);
      for (const v of optionValues(q)) walk({ ...answers, [next]: v });
    };
    walk({});
    assert.ok(n > 0);
  });

  test(`${name}: hiding a question clears its answer`, { skip: SKIP }, () => {
    const a = adapter(loaded.mod);
    // For every follow-up, set its gate so it shows, answer it, then flip the gate and check it's gone.
    for (const q of record.questions.filter((x) => x.showIf && x.showIf !== 'always')) {
      for (const tc of record.testCases) {
        if (!(q.id in tc.answers)) continue;
        const stale = { ...tc.answers };
        for (const gate of record.questions) {
          if (gate === q) break;
          for (const v of optionValues(gate)) {
            const flipped = { ...stale, [gate.id]: v };
            const ref = refVisible(record.questions, flipped);
            if (ref.visible.includes(q.id)) continue;
            assert.ok(!a.visibleIds(record, flipped).includes(q.id), `${q.id} still visible after ${gate.id}=${v}`);
            // The stale answer must not influence the verdict: compare with the answer removed.
            const cleaned = { ...flipped }; delete cleaned[q.id];
            assert.equal(a.verdict(record, flipped), a.verdict(record, cleaned), `stale ${q.id} answer changed the verdict`);
          }
        }
      }
    }
  });

  test(`${name}: every question gets "I don't know" unless allowUnknown is false`, { skip: SKIP }, () => {
    const withUnknown = pick(loaded.mod, 'withUnknown', 'optionsFor', 'questionOptions', 'options');
    if (!withUnknown) return; // covered in e2e instead
    for (const q of record.questions) {
      const opts = withUnknown(q);
      const values = (Array.isArray(opts) ? opts : opts.options).map((o) => o.value ?? o);
      assert.equal(values.includes('unknown'), q.allowUnknown !== false, q.id);
    }
  });
}
