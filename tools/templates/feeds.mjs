// Atom feeds (PLAN.md §6): /feed.xml (latest 50 history entries) and /cves/<ID>.xml (one entry per history entry).
import { escapeXml as x } from '../lib/html.mjs';
import { absolute, pageUrl, feedUrl } from '../lib/derive.mjs';

// The feed epoch: used as <updated> only when a feed has no entries (no timestamps outside data/).
export const SITE_EPOCH = '2026-11-24T00:00:00Z';
export const SITE_FEED_LIMIT = 50;

const ACTION_TITLE = {
  drafted: 'Drafted',
  updated: 'Updated',
  reviewed: 'Reviewed',
  published: 'Published',
  retracted: 'Retracted',
};

export const cveName = (rec) => (rec.tradeName ? `${rec.id} (${rec.tradeName})` : rec.id);
export const cveFeedTitle = (rec) => `${cveName(rec)}: review history · Is this fine?`;
export const SITE_FEED_TITLE = 'Is this fine? updates';

/** Every history entry of a record as a feed item, keyed by its position in the source history. */
export function historyItems(rec, reviewersById) {
  return (rec.history ?? []).map((h, index) => {
    const who = reviewersById.get(h.by);
    const name = who?.displayName ?? h.by;
    let summary = h.summary;
    if (h.aiSuggested) summary += who?.kind === 'ai' ? ' (Written by an AI agent.)' : ` (AI-suggested text, approved by ${name}.)`;
    if (h.fields?.length && !h.fields.includes('*')) summary += ` Fields: ${h.fields.join(', ')}.`;
    return {
      rec,
      index,
      at: h.at,
      id: `tag:isthisfine.com,2026:${rec.id}/history/${index}`,
      title: `${ACTION_TITLE[h.action] ?? h.action} by ${name}`,
      author: name,
      summary,
    };
  });
}

/** Newest first; ties broken by CVE id then history position, so output is stable. */
export function compareItems(a, b) {
  return Date.parse(b.at) - Date.parse(a.at) || (a.rec.id < b.rec.id ? -1 : a.rec.id > b.rec.id ? 1 : 0) || b.index - a.index;
}

export const DRAFT_FLAG = ' [draft, pending human review]';

function entry(item, { prefix }) {
  const link = absolute(pageUrl(item.rec.id));
  // Drafts only reach a feed in a --drafts build (previews, and the pre-launch live site, PLAN §14).
  // Flag them so a subscriber can't mistake a draft for a reviewed entry.
  const draft = item.rec.status === 'draft';
  const title = `${prefix ? `${cveName(item.rec)}: ${item.title}` : item.title}${draft ? DRAFT_FLAG : ''}`;
  return `  <entry>
    <id>${x(item.id)}</id>
    <title>${x(title)}</title>
    <link rel="alternate" type="text/html" href="${x(link)}"/>
    <updated>${x(item.at)}</updated>
    <author><name>${x(item.author)}</name></author>
${draft ? '    <category term="draft" label="Draft, pending human review"/>\n' : ''}    <summary type="text">${x(item.summary)}</summary>
  </entry>
`;
}

function feed({ id, title, subtitle, self, alternate, items, prefix }) {
  const updated = items[0]?.at ?? SITE_EPOCH;
  return `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${x(id)}</id>
  <title>${x(title)}</title>
  <subtitle>${x(subtitle)}</subtitle>
  <link rel="self" type="application/atom+xml" href="${x(self)}"/>
  <link rel="alternate" type="text/html" href="${x(alternate)}"/>
  <updated>${x(updated)}</updated>
  <author><name>isthisfine.com</name></author>
  <rights>Data: CC BY 4.0, isthisfine.com</rights>
${items.map((i) => entry(i, { prefix })).join('')}</feed>
`;
}

/** /cves/<ID>.xml */
export function cveFeed(rec, reviewersById) {
  const items = historyItems(rec, reviewersById).sort(compareItems);
  return feed({
    id: `tag:isthisfine.com,2026:${rec.id}`,
    title: cveFeedTitle(rec),
    subtitle: `Every draft, review, update, publication and retraction of the isthisfine.com entry for ${rec.id}.`,
    self: absolute(feedUrl(rec.id)),
    alternate: absolute(pageUrl(rec.id)),
    items,
    prefix: false,
  });
}

/** /feed.xml: the latest 50 history entries across the included CVEs. */
export function siteFeed(records, reviewersById) {
  const items = records.flatMap((r) => historyItems(r, reviewersById)).sort(compareItems).slice(0, SITE_FEED_LIMIT);
  return feed({
    id: 'tag:isthisfine.com,2026:feed',
    title: SITE_FEED_TITLE,
    subtitle: 'New, reviewed, updated and retracted CVE entries on isthisfine.com.',
    self: absolute('/feed.xml'),
    alternate: absolute('/'),
    items,
    prefix: true,
  });
}
