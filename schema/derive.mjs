// Derived fields (schema/README.md §5). Shared by the validator and tools/generate.mjs
// so the two can never disagree. Zero dependencies, pure.

export const STALE_AFTER_DAYS = 90;
export const AGENT_PROMPT_MAX_WORDS = 150;

const CONTENT_ACTIONS = new Set(["drafted", "updated", "published", "retracted"]);
const REVIEW_ACTIONS = new Set(["reviewed", "published", "updated"]);

/**
 * deriveReview(record, reviewers) → the `review` block (README §5.1).
 * `reviewers` is the parsed data/reviewers.json array.
 */
export function deriveReview(record, reviewers) {
  const kind = new Map(reviewers.map((r) => [r.id, r.kind]));
  const isHuman = (id) => kind.get(id) === "human";
  const h = record.history;

  const reviewedBy = [];
  for (const e of h) {
    if ((e.action === "reviewed" || e.action === "published") && !reviewedBy.includes(e.by)) reviewedBy.push(e.by);
  }
  const firstPublished = h.find((e) => e.action === "published") || null;
  const lastContent = [...h].reverse().find((e) => CONTENT_ACTIONS.has(e.action));
  const lastReview = [...h].reverse().find((e) => REVIEW_ACTIONS.has(e.action) && isHuman(e.by)) || null;
  const humans = new Set(h.filter((e) => isHuman(e.by)).map((e) => e.by));

  return {
    draftedBy: h[0].by,
    reviewedBy,
    publishedBy: firstPublished ? firstPublished.by : null,
    publishedAt: firstPublished ? firstPublished.at : null,
    lastUpdatedBy: lastContent.by,
    lastUpdatedAt: lastContent.at,
    lastReviewedBy: lastReview ? lastReview.by : null,
    lastReviewedAt: lastReview ? lastReview.at : null,
    staleAfterDays: STALE_AFTER_DAYS,
    selfReviewed: humans.size === 1,
  };
}

/**
 * derivePublishedReviewers(record, reviewers) → the published `reviewers` map (README §5.3):
 * every distinct `history[].by`, in first-appearance order, with public display data only.
 */
export function derivePublishedReviewers(record, reviewers) {
  const byId = new Map(reviewers.map((r) => [r.id, r]));
  const out = {};
  for (const e of record.history) {
    const r = byId.get(e.by);
    if (!r || Object.hasOwn(out, r.id)) continue;
    out[r.id] = {
      displayName: r.displayName,
      kind: r.kind,
      avatar: r.avatar,
      linkedinUrl: r.linkedinUrl,
      gravatarUrl: r.gravatarUrl,
      page: `/reviewers/#${r.id}`,
    };
  }
  return out;
}

/** Is a record stale on `today` (a Date)? Mirrors the browser rule in README §5.1. */
export function isStale(review, today = new Date()) {
  if (!review.lastReviewedAt) return true;
  const days = (today.getTime() - Date.parse(review.lastReviewedAt)) / 86400000;
  return days > review.staleAfterDays;
}

/** agentPromptBody(record) → the prompt text before the footer (README §5.2). */
export function agentPromptBody(record) {
  const lines = [
    `Check whether ${record.id} (${record.title}) affects the system we are looking at.`,
    "",
    "Look for:",
    ...record.agentPrompt.lookFor.map((s) => `- ${s}`),
    "",
    "Answer these questions:",
    ...record.questions.map((q) => `- ${q.id}: ${q.agentHint}`),
  ];
  return lines.join("\n");
}

export function countWords(text) {
  return text.split(/\s+/).filter(Boolean).length;
}

/** Full prompt: body + blank line + the footer (tooling fills the JSON URL into the footer). */
export function composeAgentPrompt(record, footer) {
  return `${agentPromptBody(record)}\n\n${footer.trim()}`;
}
