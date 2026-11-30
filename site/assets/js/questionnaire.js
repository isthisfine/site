// Questionnaire UI on top of engine.js. Answers live only in this page's memory:
// nothing is stored or sent (PLAN.md §2 rule 6).

import { h, clear } from './dom.js';
import { evaluate, optionsFor, isBasic, resolveActions } from './engine.js';
import { VERDICTS } from './labels.js';

// mountQuestionnaire({ record, questionsEl, verdictEl, text, hasDetection, idPrefix,
//   detectionHref, pendingWhere, onVerdict }). text(str, { inline }) renders mini-markup.
// idPrefix keeps ids and radio names unique when several CVEs share a page.
export function mountQuestionnaire({ record, questionsEl, verdictEl, text, hasDetection = false,
  idPrefix = '', detectionHref = '#detection', pendingWhere = ' above', onVerdict = null }) {
  const fieldsetId = (qid) => `${idPrefix}question-${qid}`;
  const questions = record.questions ?? [];
  let answers = {};
  let lastVerdict;
  const byId = new Map(questions.map((q) => [q.id, q]));
  const sets = new Map();

  const status = h('p', { class: 'vh', 'aria-live': 'polite' });
  const list = h('div', { class: 'questions' });
  const followLabel = h('p', { class: 'questions__followups-label', hidden: true }, 'Follow-up questions');

  const basics = questions.filter(isBasic);
  const followups = questions.filter((q) => !isBasic(q));
  for (const q of basics) list.append(buildQuestion(q, false));
  if (followups.length) list.append(followLabel);
  for (const q of followups) list.append(buildQuestion(q, true));

  const resetBtn = h('button', { type: 'button', class: 'btn btn--small', on: { click: reset } }, 'Clear my answers');
  clear(questionsEl).append(
    h('p', { class: 'privacy-note' }, 'Your answers stay in this browser. Nothing you pick here is sent anywhere or saved.'),
    list,
    h('div', { class: 'q__actions' }, resetBtn),
    status);

  function buildQuestion(q, isFollowup) {
    const fid = fieldsetId(q.id);
    const opts = h('div', { class: 'q__options' });
    optionsFor(q).forEach((o, i) => {
      const iid = `${fid}-${i}`;
      const input = h('input', { type: 'radio', name: idPrefix + q.id, id: iid, value: o.value });
      input.addEventListener('change', () => { if (input.checked) choose(q.id, o.value); });
      opts.append(h('div', { class: ['q__option', o.unknown && 'q__option--unknown'] }, input, h('label', { for: iid }, o.label)));
    });
    const help = [];
    if (q.howWouldIKnow) help.push(text(q.howWouldIKnow));
    if (q.agentHint) help.push(h('p', { class: 'hint' }, h('span', { class: 'hint__label' }, 'For an agent: '), q.agentHint));
    const fs = h('fieldset', { class: ['q', isFollowup && 'q--followup'], id: fid, hidden: isFollowup },
      h('legend', null, text(q.prompt, { inline: true })),
      opts,
      help.length ? h('details', { class: 'disclosure' }, h('summary', null, 'How would I know?'), h('div', { class: 'disclosure__body' }, help)) : null);
    sets.set(q.id, fs);
    return fs;
  }

  function choose(qid, value) {
    answers = { ...answers, [qid]: value };
    update(true);
  }

  function reset() {
    answers = {};
    for (const fs of sets.values()) for (const input of fs.querySelectorAll('input')) input.checked = false;
    update(true);
    sets.values().next().value?.querySelector('input')?.focus();
  }

  function update(announce) {
    const before = new Set(questions.filter((q) => !sets.get(q.id).hidden).map((q) => q.id));
    const r = evaluate(record, answers);
    answers = r.answers;
    for (const id of r.hidden) {
      const fs = sets.get(id);
      fs.hidden = true;
      for (const input of fs.querySelectorAll('input')) input.checked = false;
    }
    for (const id of r.visible) sets.get(id).hidden = false;
    followLabel.hidden = !followups.some((q) => r.visible.includes(q.id));

    renderVerdict(r);

    if (announce) {
      const added = r.visible.filter((id) => !before.has(id)).length;
      const msgs = [];
      if (added) msgs.push(`${added} follow-up question${added === 1 ? '' : 's'} added below.`);
      const v = r.verdict?.verdict ?? null;
      if (v !== lastVerdict) msgs.push(v ? `Verdict: ${VERDICTS[v]?.full ?? v}.` : '');
      lastVerdict = v;
      status.textContent = msgs.filter(Boolean).join(' ');
    }
  }

  function renderVerdict(r) {
    clear(verdictEl);
    verdictEl.dataset.verdict = r.verdict?.verdict ?? 'pending';
    if (!r.verdict) {
      const n = r.missing.length;
      verdictEl.append(h('div', { class: 'verdict verdict--pending' },
        h('p', { class: 'verdict__label' }, 'No verdict yet'),
        h('p', null, `Answer the ${n === 1 ? 'last question' : `${n} remaining questions`}${pendingWhere}. “I don’t know” counts as an answer.`)));
      onVerdict?.(null);
      return;
    }
    const v = r.verdict.verdict;
    const box = h('div', { class: ['verdict', `verdict--${v}`] },
      h('p', { class: 'verdict__label' }, VERDICTS[v]?.full ?? v));
    if (r.verdict.message) box.append(h('div', { class: 'verdict__message' }, text(r.verdict.message)));

    const actions = resolveActions(record, r.verdict.actions);
    if (actions.length) {
      box.append(h('div', { class: 'verdict__actions' },
        h('h3', null, 'What to do'),
        h('ul', null, actions.map(actionItem))));
    }

    if (v === 'not-enough-info' && r.unknown.length) {
      box.append(h('div', { class: 'verdict__actions' },
        h('h3', null, 'Still unknown'),
        h('p', null, 'You answered “I don’t know” to these. Find out, then change the answer:'),
        h('ul', null, r.unknown.map((id) => h('li', null,
          h('a', { href: `#${fieldsetId(id)}` }, text(byId.get(id)?.prompt ?? id, { inline: true })))))));
    }

    if (hasDetection && (v === 'likely-affected' || v === 'remediate' || v === 'not-enough-info')) {
      box.append(h('p', { class: 'verdict__actions' }, 'Also check whether you’re already compromised: ', h('a', { href: detectionHref }, 'signs to look for'), '.'));
    }
    verdictEl.append(box);
    onVerdict?.(v);
  }

  function actionItem(a) {
    if (a.type === 'update') {
      const u = a.item;
      return h('li', null, h('strong', null, `Update ${u.product}`), u.target ? ` to ${u.target}.` : '.', u.notes ? [' ', text(u.notes, { inline: true })] : null);
    }
    return h('li', null, h('strong', null, 'Mitigate: '), text(a.item.text, { inline: true }));
  }

  update(false);
  return { reset, get answers() { return { ...answers }; } };
}

