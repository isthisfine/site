// qa's reference questionnaire engine (the oracle), written from PLAN.md §4.4 and schema/README.md §2,
// independently of both frontend's and data's engines.

export function refCond(c, answers) {
  if (c === 'always') return true;
  if (c == null) return true;
  if ('q' in c && 'is' in c) return answers[c.q] === c.is;
  if ('q' in c && 'in' in c) return c.in.includes(answers[c.q]);
  if ('answered' in c) return answers[c.answered] !== undefined;
  if ('all' in c) return c.all.every((x) => refCond(x, answers));
  if ('any' in c) return c.any.some((x) => refCond(x, answers));
  if ('not' in c) return !refCond(c.not, answers);
  throw new Error(`unknown condition ${JSON.stringify(c)}`);
}
/** Visible question ids, and the answers with hidden ones cleared (showIf only looks backwards). */
export function refVisible(questions, answers) {
  const kept = {};
  const visible = [];
  for (const q of questions) {
    if (refCond(q.showIf ?? 'always', kept)) {
      visible.push(q.id);
      if (answers[q.id] !== undefined) kept[q.id] = answers[q.id];
    }
  }
  return { visible, answers: kept };
}
export function refEvaluate(record, rawAnswers) {
  const { visible, answers } = refVisible(record.questions, rawAnswers);
  const complete = visible.every((id) => answers[id] !== undefined);
  if (!complete) return { complete, verdict: null, visible, answers };
  const rule = record.verdictRules.find((r) => refCond(r.when, answers));
  return { complete, verdict: rule.verdict, rule, visible, answers };
}

export const optionValues = (q) => [...q.options.map((o) => o.value), ...(q.allowUnknown === false ? [] : ['unknown'])];
