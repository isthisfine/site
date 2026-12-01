// What a contribution may change (PLAN.md §8.7). The contributor checks their branch with `itf scope`;
// the admin checks a pull request with `itf pr-check`, which closes it when anything is out of bounds.
// Everything here is pure: callers pass the list of changes and readers for the base and head versions.

const ID = 'CVE-\\d{4}-\\d{4,}';

/** Every path a contribution may touch, with what it is. Anything else is rejected. */
export const ALLOWED = [
  { re: new RegExp(`^data/cves/(${ID})\\.json$`), kind: 'record', label: 'data/cves/<CVE-ID>.json (the record)' },
  { re: /^data\/reviewers\.json$/, kind: 'reviewers', label: 'data/reviewers.json (adding yourself, first contribution only)' },
  { re: /^site\/assets\/reviewers\/([a-z0-9][a-z0-9-]*)\.jpg$/, kind: 'avatar', label: 'site/assets/reviewers/<your-id>.jpg (your avatar, first contribution only)' },
  { re: new RegExp(`^site/cve/(${ID})/index\\.html$`), kind: 'generated-cve', label: 'site/cve/<CVE-ID>/index.html (generated)' },
  { re: new RegExp(`^site/cves/(${ID})\\.(?:json|xml)$`), kind: 'generated-cve', label: 'site/cves/<CVE-ID>.json and .xml (generated)' },
  { re: /^site\/(cves\/index\.json|feed\.xml|sitemap\.xml|reviewers\/index\.html|hall-of-hype\/index\.html)$/, kind: 'generated', label: 'site/cves/index.json, site/feed.xml, site/sitemap.xml, site/reviewers/index.html, site/hall-of-hype/index.html (generated)' },
];

export const DEFAULT_LIMITS = { maxRecords: 1, maxRecordBytes: 256 * 1024, maxAvatarBytes: 100 * 1024 };
const CONTRIBUTOR_ACTIONS = new Set(['drafted', 'updated', 'reviewed']);
const REGULAR_FILE = '100644';

export function allowedLabels() {
  return ALLOWED.map((a) => a.label);
}

function classify(path) {
  for (const a of ALLOWED) {
    const m = a.re.exec(path);
    if (m) return { kind: a.kind, id: m[1] ?? null };
  }
  return null;
}

const parseJson = (buf) => {
  try {
    return { ok: true, value: JSON.parse(buf.toString('utf8')) };
  } catch (e) {
    return { ok: false, error: e.message };
  }
};

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Check a contribution.
 *   changes: [{ status: 'A'|'M'|'D'|'T'|…, oldMode, newMode, path }] (renames already split into D + A)
 *   readBase(path), readHead(path): Buffer or null
 *   adminIds: reviewer ids that only admins may write history as
 * Returns { violations: string[], notes: string[], records: string[], newReviewers: string[], authors: string[] }.
 */
export function checkScope({ changes, readBase, readHead, adminIds = [], limits = DEFAULT_LIMITS }) {
  const violations = [];
  const notes = [];
  const records = [];
  const newReviewers = [];
  const authors = new Set();
  const avatars = [];
  const generatedIds = [];
  const reserved = new Set(['claude', ...adminIds]);

  if (!changes.length) notes.push('No changes compared with main.');

  for (const c of changes) {
    const what = classify(c.path);
    if (!what) {
      violations.push(`${c.path}: not a file contributions may change`);
      continue;
    }
    if (c.status === 'D') {
      violations.push(`${c.path}: contributions can't delete files`);
      continue;
    }
    if (!['A', 'M'].includes(c.status)) {
      violations.push(`${c.path}: unexpected change type "${c.status}"`);
      continue;
    }
    if (c.newMode !== REGULAR_FILE) {
      const kind = c.newMode === '120000' ? 'a symbolic link' : c.newMode === '100755' ? 'an executable file' : c.newMode === '160000' ? 'a submodule' : `mode ${c.newMode}`;
      violations.push(`${c.path}: is ${kind}; only plain files are allowed`);
      continue;
    }
    if (what.kind === 'record') records.push({ id: what.id, path: c.path, status: c.status });
    else if (what.kind === 'avatar') avatars.push({ id: what.id, path: c.path });
    else if (what.kind === 'generated-cve') generatedIds.push({ id: what.id, path: c.path });
  }

  if (records.length > limits.maxRecords) violations.push(`changes ${records.length} CVE records; a contribution may change at most ${limits.maxRecords}`);

  // Reviewers: existing entries untouched, at most one new human entry appended.
  const reviewersChange = changes.find((c) => c.path === 'data/reviewers.json' && ['A', 'M'].includes(c.status));
  if (reviewersChange) {
    const before = parseJson(readBase('data/reviewers.json') ?? Buffer.from('[]'));
    const after = parseJson(readHead('data/reviewers.json') ?? Buffer.from('null'));
    if (!after.ok || !Array.isArray(after.value)) violations.push('data/reviewers.json: not a JSON array');
    else if (!before.ok || !Array.isArray(before.value)) violations.push('data/reviewers.json: the base version is unreadable');
    else {
      const prefix = after.value.slice(0, before.value.length);
      if (!same(prefix, before.value)) violations.push('data/reviewers.json: changes or reorders existing reviewers; contributions may only add themselves at the end');
      const added = after.value.slice(before.value.length);
      if (added.length > 1) violations.push(`data/reviewers.json: adds ${added.length} reviewers; at most 1`);
      for (const r of added) {
        const id = r?.id;
        if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(id)) violations.push('data/reviewers.json: a new reviewer has a missing or malformed id');
        else if (reserved.has(id) || before.value.some((x) => x?.id === id)) violations.push(`data/reviewers.json: new reviewer id "${id}" is already taken or reserved`);
        if (r?.kind !== 'human') violations.push(`data/reviewers.json: new reviewer "${id}" must have kind "human"`);
        if (r?.avatar !== null && r?.avatar !== `assets/reviewers/${id}.jpg`) violations.push(`data/reviewers.json: new reviewer "${id}" has an unexpected avatar path`);
        if (typeof id === 'string') newReviewers.push(id);
      }
    }
  }

  // Avatars: only the new reviewer's, a real JPEG, small.
  for (const a of avatars) {
    if (!newReviewers.includes(a.id)) violations.push(`${a.path}: avatars may only be added for a reviewer added in the same contribution`);
    const buf = readHead(a.path);
    if (!buf) violations.push(`${a.path}: unreadable`);
    else {
      if (buf.length > limits.maxAvatarBytes) violations.push(`${a.path}: ${buf.length} bytes, over the ${limits.maxAvatarBytes}-byte limit`);
      if (!(buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)) violations.push(`${a.path}: not a JPEG image`);
    }
  }

  // Records: well-formed, still a draft (or unchanged status), history only appended, never as an admin.
  for (const r of records) {
    const buf = readHead(r.path);
    if (!buf) {
      violations.push(`${r.path}: unreadable`);
      continue;
    }
    if (buf.length > limits.maxRecordBytes) violations.push(`${r.path}: ${buf.length} bytes, over the ${limits.maxRecordBytes}-byte limit`);
    const head = parseJson(buf);
    if (!head.ok || typeof head.value !== 'object' || head.value === null || Array.isArray(head.value)) {
      violations.push(`${r.path}: not a JSON object`);
      continue;
    }
    const rec = head.value;
    if (rec.id !== r.id) violations.push(`${r.path}: its "id" is ${JSON.stringify(rec.id)}, not ${r.id}`);
    const baseBuf = r.status === 'M' ? readBase(r.path) : null;
    const base = baseBuf ? parseJson(baseBuf) : null;
    const baseRec = base?.ok ? base.value : null;
    if (r.status === 'M' && !baseRec) violations.push(`${r.path}: the base version is unreadable`);
    if (!baseRec && rec.status !== 'draft') violations.push(`${r.path}: a new record must have status "draft" (an admin publishes it)`);
    if (baseRec && rec.status !== baseRec.status) violations.push(`${r.path}: changes status from "${baseRec.status}" to "${rec.status}"; only admins change a record's status`);
    const before = Array.isArray(baseRec?.history) ? baseRec.history : [];
    const after = Array.isArray(rec.history) ? rec.history : null;
    if (!after) {
      violations.push(`${r.path}: has no history`);
      continue;
    }
    if (!same(after.slice(0, before.length), before)) violations.push(`${r.path}: changes or removes existing history entries; contributions may only add new ones`);
    const added = after.slice(before.length);
    if (!added.length) violations.push(`${r.path}: changed without a new history entry (save it with itf save)`);
    for (const e of added) {
      if (!CONTRIBUTOR_ACTIONS.has(e?.action)) violations.push(`${r.path}: adds a "${e?.action}" history entry; contributions may only add drafted, updated or reviewed`);
      if (reserved.has(e?.by)) violations.push(`${r.path}: adds a history entry as "${e?.by}", which only ${e?.by === 'claude' ? 'the site team' : 'an admin'} may use`);
      if (typeof e?.by === 'string') authors.add(e.by);
    }
  }
  if (authors.size > 1) violations.push(`new history entries name more than one person (${[...authors].join(', ')}); a contribution comes from one person`);
  if (newReviewers.length && authors.size && !authors.has(newReviewers[0])) violations.push(`adds reviewer "${newReviewers[0]}" but the history entries are by ${[...authors].join(', ')}`);
  const baseReviewersJson = parseJson(readBase('data/reviewers.json') ?? Buffer.from('[]'));
  const baseReviewers = baseReviewersJson.ok && Array.isArray(baseReviewersJson.value) ? baseReviewersJson.value : [];
  for (const id of authors) {
    if (newReviewers.includes(id)) continue;
    if (baseReviewers.some((x) => x?.id === id)) notes.push(`history entries are by "${id}", an existing reviewer. Confirm the pull request's author really is that person.`);
    else violations.push(`history entries are by "${id}", who isn't a registered reviewer`);
  }

  // Generated per-CVE files only for the record this contribution changes.
  const recordIds = new Set(records.map((r) => r.id));
  for (const g of generatedIds) if (!recordIds.has(g.id)) violations.push(`${g.path}: generated file for ${g.id}, which this contribution doesn't change`);

  return { violations, notes, records: records.map((r) => r.id), newReviewers, authors: [...authors] };
}

/** Parse `git diff --raw -z --no-renames` output into [{ status, oldMode, newMode, path }]. */
export function parseRawDiff(out) {
  const parts = out.split('\0');
  const changes = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const meta = parts[i];
    if (!meta.startsWith(':')) break;
    const [oldMode, newMode, , , status] = meta.slice(1).split(' ');
    changes.push({ status: status[0], oldMode, newMode, path: parts[i + 1] });
  }
  return changes;
}

/** The comment posted when a pull request is closed for touching files outside the contribution flow. */
export function rejectionComment(violations) {
  return [
    'This pull request was closed automatically because it changes things a contribution may not change:',
    '',
    ...violations.map((v) => `- ${v}`),
    '',
    'Contributions add or update one CVE record (and, the first time, add you as a reviewer). The full list of files a contribution may touch is in `contribute/AGENTS.md`, and `node tools/itf/itf.mjs scope` checks your branch before you push.',
    '',
    'For anything else (site code, design, docs, tooling), please open an issue instead.',
  ].join('\n');
}
