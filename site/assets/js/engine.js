// Questionnaire engine (PLAN.md §4.4). Pure: no DOM, no network, no storage.
// Node tests import it directly:  import { evaluate, runTestCases } from '../../site/assets/js/engine.js'
//
// Answers are a plain object { [questionId]: optionValue }.

export const UNKNOWN = 'unknown';
export const UNKNOWN_LABEL = 'I don’t know';
export const VERDICT_IDS = Object.freeze(['fine', 'remediate', 'likely-affected', 'not-enough-info']);

// A question's options, with the automatic "I don't know" option appended unless allowUnknown is false.
export function optionsFor(question) {
  const opts = (question.options ?? []).map((o) => ({ value: o.value, label: o.label }));
  if (question.allowUnknown !== false && !opts.some((o) => o.value === UNKNOWN)) {
    opts.push({ value: UNKNOWN, label: UNKNOWN_LABEL, unknown: true });
  }
  return opts;
}

function has(answers, id) {
  return Object.prototype.hasOwnProperty.call(answers, id) && answers[id] !== undefined && answers[id] !== null;
}

// Condition grammar:
export function evalCondition(cond, answers = {}) {
  if (cond === 'always') return true;
  if (cond === null || typeof cond !== 'object' || Array.isArray(cond)) {
    throw new TypeError(`Invalid condition: ${JSON.stringify(cond)}`);
  }
  const keys = Object.keys(cond);
  if ('q' in cond) {
    if (keys.length !== 2) throw new TypeError(`Condition with "q" needs exactly one of "is"/"in": ${JSON.stringify(cond)}`);
    if ('is' in cond) return has(answers, cond.q) && answers[cond.q] === cond.is;
    if ('in' in cond && Array.isArray(cond.in)) return has(answers, cond.q) && cond.in.includes(answers[cond.q]);
    throw new TypeError(`Condition with "q" needs "is" or an "in" array: ${JSON.stringify(cond)}`);
  }
  if (keys.length !== 1) throw new TypeError(`Invalid condition: ${JSON.stringify(cond)}`);
  if ('answered' in cond) return has(answers, cond.answered);
  if ('all' in cond && Array.isArray(cond.all)) return cond.all.every((c) => evalCondition(c, answers));
  if ('any' in cond && Array.isArray(cond.any)) return cond.any.some((c) => evalCondition(c, answers));
  if ('not' in cond) return !evalCondition(cond.not, answers);
  throw new TypeError(`Invalid condition: ${JSON.stringify(cond)}`);
}

// true when the question is shown up front (no showIf).
export function isBasic(question) {
  return question.showIf === null || question.showIf === undefined;
}

// Work out which questions are visible and drop answers that no longer count:
export function settle(questions = [], answers = {}) {
  const clean = {};
  const visible = [];
  const hidden = [];
  for (const q of questions) {
    if (!isBasic(q) && !evalCondition(q.showIf, clean)) {
      hidden.push(q.id);
      continue;
    }
    visible.push(q.id);
    if (has(answers, q.id) && optionsFor(q).some((o) => o.value === answers[q.id])) {
      clean[q.id] = answers[q.id];
    }
  }
  return { answers: clean, visible, hidden };
}

// Evaluate a record against answers. Returns { answers (cleaned), visible, hidden,
// missing (= unanswered), unknown, complete, ruleIndex, verdict }, where verdict is
// null until complete, then { verdict, message, actions, rule }.
export function evaluate(record, answers = {}) {
  const questions = record.questions ?? [];
  const rules = record.verdictRules ?? [];
  const s = settle(questions, answers);
  const missing = s.visible.filter((id) => !has(s.answers, id));
  const unknown = s.visible.filter((id) => s.answers[id] === UNKNOWN);
  const result = {
    answers: s.answers,
    visible: s.visible,
    hidden: s.hidden,
    missing,
    unanswered: missing,     // alias of missing
    unknown,
    complete: missing.length === 0,
    verdict: null,
    ruleIndex: null,
  };
  if (!result.complete) return result;
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    if (evalCondition(rule.when, s.answers)) {
      result.verdict = { verdict: rule.verdict, message: rule.message ?? '', actions: rule.actions ?? [], rule: i };
      result.ruleIndex = i;
      return result;
    }
  }
  result.verdict = { verdict: 'not-enough-info', message: '', actions: [], rule: -1 };
  return result;
}

// Turn rule actions into the remediation items they point at.
export function resolveActions(record, actions = []) {
  const updates = record.remediation?.updates ?? [];
  const mitigations = record.remediation?.mitigations ?? [];
  const out = [];
  for (const a of actions) {
    if (a?.type === 'update' && Number.isInteger(a.ref) && updates[a.ref]) out.push({ type: 'update', item: updates[a.ref] });
    else if (a?.type === 'mitigation') {
      const m = mitigations.find((x) => x.id === a.ref);
      if (m) out.push({ type: 'mitigation', item: m });
    }
  }
  return out;
}

// Verdicts the rules can produce, in rule order, without duplicates.
export function reachableVerdicts(record) {
  return [...new Set((record.verdictRules ?? []).map((r) => r.verdict))];
}

// Run a record's testCases. Each case is { answers, expect }.
export function runTestCases(record) {
  return (record.testCases ?? []).map((tc, index) => {
    const r = evaluate(record, tc.answers ?? {});
    const got = r.verdict ? r.verdict.verdict : null;
    return { index, expect: tc.expect, got, pass: got === tc.expect, missing: r.missing, rule: r.verdict?.rule ?? null };
  });
}
