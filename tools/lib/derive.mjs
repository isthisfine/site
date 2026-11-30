// Published-record shapes (PLAN.md §4.5, §4.7, §6). The derivation rules themselves
// (review block, agent prompt body, staleness) live in data's schema/derive.mjs, so the
// validator and the generator can never disagree. This file only assembles output.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as rules from '../../schema/derive.mjs';

export const SITE_ORIGIN = 'https://isthisfine.com';
export const { STALE_AFTER_DAYS, AGENT_PROMPT_MAX_WORDS, agentPromptBody, countWords, isStale } = rules;

const FOOTER_PATH = fileURLToPath(new URL('../templates/agent-footer.txt', import.meta.url));
let footerCache = null;

/** The standard safety footer (tools/templates/agent-footer.txt), with {jsonUrl} still in it. */
export function agentFooterTemplate() {
  if (footerCache === null) footerCache = readFileSync(FOOTER_PATH, 'utf8').trim();
  return footerCache;
}

export const pageUrl = (id) => `/cve/${id}/`;
export const jsonUrl = (id) => `/cves/${id}.json`;
export const feedUrl = (id) => `/cves/${id}.xml`;
export const absolute = (path) => `${SITE_ORIGIN}${path}`;

/** The footer with this record's absolute JSON URL filled in. */
export function agentFooter(id) {
  return agentFooterTemplate().replace('{jsonUrl}', absolute(jsonUrl(id)));
}

/** agentPrompt.text = schema/derive.mjs body + blank line + footer (schema/README.md §5.2). */
export function composeAgentPrompt(record) {
  return rules.composeAgentPrompt(record, agentFooter(record.id));
}

export function deriveReview(record, reviewers) {
  return rules.deriveReview(record, reviewers);
}

/** Whole days since lastReviewedAt (null if no human has reviewed it). */
export function daysSinceReview(review, now = new Date()) {
  if (!review?.lastReviewedAt) return null;
  return Math.floor((now.getTime() - Date.parse(review.lastReviewedAt)) / 86_400_000);
}


/**
 * The published record (/cves/<ID>.json): source order kept, `testCases` stripped,
 * `agentPrompt.text` and `review` (right after `history`) derived, and a `reviewers`
 * map with the public card of everyone in `history`.
 */
export function publishedRecord(record, reviewers) {
  const out = {};
  for (const [k, v] of Object.entries(record)) {
    if (k === 'testCases' || k === 'review') continue;
    if (k === 'agentPrompt') {
      out.agentPrompt = { lookFor: v.lookFor, text: composeAgentPrompt(record) };
      continue;
    }
    out[k] = v;
    if (k === 'history') out.review = deriveReview(record, reviewers);
  }
  // schema/README.md §5.3: { displayName, kind, avatar ("assets/reviewers/<id>.jpg", site-root relative), linkedinUrl, gravatarUrl, page }.
  out.reviewers = rules.derivePublishedReviewers(record, reviewers);
  return out;
}

/** One entry of /cves/index.json. `assessment` and `kev` keep the record's shape so labels.js badgesFor() works on both. */
export function indexEntry(record, reviewers) {
  const review = deriveReview(record, reviewers);
  const a = record.assessment;
  const c = record.official.cvss;
  // The collapsed home-page block's byline: the latest history actor (lead's rule, V5/V6).
  const authorId = review.lastUpdatedBy ?? review.draftedBy;
  const authorRec = reviewers.find((r) => r.id === authorId);
  const entry = {
    id: record.id,
    status: record.status,
    tradeName: record.tradeName ?? null,
    aliases: record.aliases ?? [],
    title: record.title,
    summary: record.summary,
    official: { baseScore: c.baseScore, version: c.version, vector: c.vector, source: c.source, sourceName: c.sourceName },
    assessment: {
      takeaway: a.takeaway,
      impact: a.impact,
      access: a.access,
      userInteraction: a.userInteraction,
      timeToExploit: { bucket: a.timeToExploit.bucket },
      exploitMaturity: a.exploitMaturity,
    },
    kev: { listed: record.kev.listed, dateAdded: record.kev.dateAdded, checkedAt: record.kev.checkedAt },
    affected: record.affected.map((x) => ({ vendor: x.vendor, product: x.product })),
    review: {
      publishedAt: review.publishedAt,
      lastUpdatedAt: review.lastUpdatedAt,
      lastReviewedAt: review.lastReviewedAt,
      staleAfterDays: review.staleAfterDays,
    },
    author: { id: authorId, displayName: authorRec?.displayName ?? authorId },
    url: pageUrl(record.id),
    json: jsonUrl(record.id),
    feed: feedUrl(record.id),
  };
  // Hype chip: only for a named CVE that has been scored. Roast and stickers stay in the full record.
  if (record.fun && record.tradeName) entry.fun = { lameNameScore: record.fun.lameNameScore };
  return entry;
}

/** Newest lastUpdatedAt first, then id, for a stable order (PLAN.md §5.3). */
export function byUpdated(reviewers) {
  return (a, b) => {
    const ta = Date.parse(deriveReview(a, reviewers).lastUpdatedAt) || 0;
    const tb = Date.parse(deriveReview(b, reviewers).lastUpdatedAt) || 0;
    return tb - ta || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  };
}
