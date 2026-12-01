// Review history entries (PLAN.md §4.7, schema/README.md §5.1). Every recorded action appends one.

export const ACTIONS = ['drafted', 'updated', 'reviewed', 'published', 'retracted'];

/** ISO date-time at second precision, e.g. 2026-11-24T15:02:00Z. */
export const stamp = (d = new Date()) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

export function makeEntry({ by, action, summary, fields = [], aiSuggested = false, at = new Date() }) {
  if (!ACTIONS.includes(action)) throw new Error(`unknown history action "${action}"`);
  if (!by) throw new Error('history entry needs `by` (the reviewer id of the person acting)');
  if (!summary || !String(summary).trim()) throw new Error('history entry needs a one-line summary');
  const entry = { at: typeof at === 'string' ? at : stamp(at), by, action, summary: String(summary).trim(), fields: [...new Set(fields)] };
  if (aiSuggested) entry.aiSuggested = true;
  return entry;
}

/** Append an entry, keeping `history` sorted by time (the validator requires it). Returns a new record. */
export function appendHistory(record, entry) {
  const history = [...(record.history ?? [])];
  const last = history[history.length - 1];
  let e = entry;
  if (last && Date.parse(e.at) <= Date.parse(last.at)) e = { ...e, at: stamp(new Date(Date.parse(last.at) + 1000)) };
  history.push(e);
  return { ...record, history };
}

const NESTED = new Set(['official', 'kev', 'assessment', 'remediation', 'agentPrompt', 'fun']);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Dotted field paths that differ between two versions of a record (history[].fields). */
export function changedFields(before, after) {
  const out = [];
  const keys = new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})]);
  for (const k of keys) {
    if (k === 'history' || k === 'review') continue;
    const a = before?.[k];
    const b = after?.[k];
    if (same(a, b)) continue;
    if (NESTED.has(k) && a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a)) {
      for (const sub of new Set([...Object.keys(a), ...Object.keys(b)])) if (!same(a[sub], b[sub])) out.push(`${k}.${sub}`);
    } else out.push(k);
  }
  return out.sort();
}

/**
 * requireSecondReviewer (config.json, PLAN.md §8.6): refuse to publish unless a second human,
 * other than the drafter, has touched the record. AI entries don't count as a person.
 */
export function secondReviewerProblem(record, publisherId, reviewers) {
  const kind = new Map(reviewers.map((r) => [r.id, r.kind]));
  const humans = new Set((record.history ?? []).filter((e) => kind.get(e.by) === 'human').map((e) => e.by));
  humans.add(publisherId);
  if (humans.size < 2) {
    return 'requireSecondReviewer is on, and no second person has reviewed this record. Ask another admin to run "Review with no changes" first.';
  }
  return null;
}
