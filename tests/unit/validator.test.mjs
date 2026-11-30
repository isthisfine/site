// Validator tests (PLAN.md §4, §4.8; schema/README.md §8–9): every real record passes, and each rule
// rejects a record mutated to break it. Base fixtures are the real records, so the tests track the data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { importIfExists, cveRecords, readJSON, DATA, SITE } from './helpers.mjs';
import { existsSync } from 'node:fs';

const v = await importIfExists('schema/validate.mjs');
const SKIP = !v && 'schema/validate.mjs not written yet (D2)';
const records = cveRecords();
const glossaryPath = join(DATA, 'glossary.json');
const reviewersPath = join(DATA, 'reviewers.json');
const NEED_DATA = SKIP || ((records.length === 0 || !existsSync(glossaryPath) || !existsSync(reviewersPath)) && 'data/ not seeded yet (D3, D4)');

const ctx = () => ({ glossary: readJSON(glossaryPath), reviewers: readJSON(reviewersPath) });
const clone = (x) => structuredClone(x);
const base = () => clone(records[0].record);
const errorsOf = (record, opts = {}) => {
  const r = v.mod.validateCve(record, { ...ctx(), fileName: `${record.id}.json`, ...opts });
  return r.errors ?? r;
};
const describe = (errs) => errs.map((e) => `${e.path ?? ''} [${e.rule ?? ''}] ${e.message ?? e}`).join('\n    ');

/** Assert the mutated record is rejected, optionally with an error at (or under) a JSON pointer. */
function rejects(mutate, { path, rule, opts } = {}) {
  const r = base();
  mutate(r);
  const errs = errorsOf(r, opts);
  assert.ok(errs.length > 0, 'expected at least one error, got none');
  if (path) {
    const re = path instanceof RegExp ? path : new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`);
    assert.ok(errs.some((e) => re.test(e.path ?? '')), `no error at ${path}; got:\n    ${describe(errs)}`);
  }
  if (rule) assert.ok(errs.some((e) => rule.test(`${e.rule} ${e.message}`)), `no error matching ${rule}; got:\n    ${describe(errs)}`);
  return errs;
}

test('validator exports the documented API (schema/README.md §9)', { skip: SKIP }, () => {
  for (const name of ['validateAll', 'validateCve', 'validateGlossary', 'validateReviewers', 'findEmailLike'])
    assert.equal(typeof v.mod[name], 'function', name);
});

test('data/ validates with zero errors', { skip: NEED_DATA }, () => {
  const r = v.mod.validateAll({ dataDir: DATA, siteDir: SITE });
  assert.equal(r.errors.length, 0, describe(r.errors));
});

test('every real record validates on its own', { skip: NEED_DATA }, () => {
  for (const { record } of records) assert.deepEqual(errorsOf(clone(record)).map((e) => e.path), [], record.id);
});

// ---- one mutation per rule ----------------------------------------------------------------------
const q = (r, pred) => r.questions.find(pred);
const firstFollowUp = (r) => r.questions.findIndex((x) => x.showIf && x.showIf !== 'always');

const MUTATIONS = {
  // §1.3 / §8.2 score and KEV
  'score below 7.5': [(r) => { r.official.cvss.baseScore = 7.4; }, { path: '/official/cvss' }],
  'score that disagrees with the 3.1 vector': [(r) => {
    if (r.official.cvss.version !== '3.1') return; r.official.cvss.baseScore = r.official.cvss.baseScore === 10 ? 9.9 : 10; }, { path: '/official/cvss' }],
  'vector prefix that does not match version': [(r) => { r.official.cvss.vector = r.official.cvss.vector.replace(/^CVSS:\d\.\d/, 'CVSS:2.0'); }, { path: '/official/cvss' }],
  'KEV listed without exploited-in-the-wild': [(r) => { r.kev = { ...r.kev, listed: true, dateAdded: r.kev.checkedAt }; r.assessment.exploitMaturity = 'poc-public'; }, {}],
  'KEV listed with no dateAdded': [(r) => { r.kev.listed = true; r.kev.dateAdded = null; r.assessment.exploitMaturity = 'exploited-in-the-wild'; }, { path: '/kev' }],
  'KEV checkedAt missing': [(r) => { delete r.kev.checkedAt; }, { path: '/kev' }],
  'no nvd reference': [(r) => { r.references = r.references.filter((x) => x.kind !== 'nvd'); }, {}],
  'EPSS stored instead of linked': [(r) => { r.epss = { score: 0.9 }; }, {}],
  'epssUrl for another CVE': [(r) => { r.epssUrl = 'https://api.first.org/data/v1/epss?cve=CVE-2000-0001'; }, { path: '/epssUrl' }],

  // §4.2 / §8.4 citations and markup
  'citation to a missing reference': [(r) => { r.assessment.reality += ' [[ref:does-not-exist]]'; }, { path: '/assessment/reality' }],
  'reality paragraph with no citation': [(r) => { r.assessment.reality += '\n\nThis paragraph claims something with no source.'; }, { path: '/assessment/reality' }],
  'timeToExploit explanation with no citation': [(r) => { r.assessment.timeToExploit.explanation = 'It takes hours.'; }, { path: '/assessment/timeToExploit' }],
  'forced term link to a missing glossary term': [(r) => { r.summary += ' {{term:not-a-term}}'; }, { path: '/summary' }],
  'unpaired bold in a markup field': [(r) => { r.summary += ' **oops'; }, { path: '/summary' }],
  'markup in a plain field': [(r) => { r.title = `**${r.title}**`; }, { path: '/title' }],
  'a citation in a plain field': [(r) => { r.official.description += ' [[ref:nvd]]'; }, { path: '/official/description' }],
  'javascript: reference URL': [(r) => { r.references[0].url = 'javascript:alert(1)'; }, { path: '/references/0' }],
  'http: reference URL': [(r) => { r.references[0].url = 'http://nvd.nist.gov/'; }, { path: '/references/0' }],
  'duplicate reference ids': [(r) => { r.references.push(clone(r.references[0])); }, { path: '/references' }],

  // §4.3 fixed categories
  'unknown impact value': [(r) => { r.assessment.impact = ['world-ending']; }, { path: '/assessment/impact' }],
  'empty impact list': [(r) => { r.assessment.impact = []; }, { path: '/assessment/impact' }],
  'unknown access value': [(r) => { r.assessment.access = 'telepathy'; }, { path: '/assessment/access' }],
  'unknown time bucket': [(r) => { r.assessment.timeToExploit.bucket = 'seconds'; }, { path: '/assessment/timeToExploit' }],
  'userInteraction as a string': [(r) => { r.assessment.userInteraction = 'no'; }, { path: '/assessment/userInteraction' }],
  'unknown top-level property': [(r) => { r.surprise = true; }, {}],
  'bad status': [(r) => { r.status = 'live'; }, { path: '/status' }],

  // §4.4 / §8.3 questions and rules
  'duplicate question ids': [(r) => { r.questions.push({ ...clone(r.questions[0]) }); }, { path: '/questions' }],
  'showIf pointing at a later question': [(r) => {
    const i = firstFollowUp(r); const later = r.questions.at(-1).id;
    (r.questions[i >= 0 ? i : 0]).showIf = { q: later, is: r.questions.at(-1).options[0].value };
    if (i < 0) r.questions[0].showIf = { q: later, is: 'x' }; }, { path: '/questions' }],
  'showIf pointing at a missing question': [(r) => { r.questions[r.questions.length - 1].showIf = { q: 'q-missing', is: 'yes' }; }, { path: '/questions' }],
  'showIf on its own question': [(r) => { const last = r.questions.at(-1); last.showIf = { q: last.id, is: last.options[0].value }; }, { path: '/questions' }],
  'condition value that is not an option': [(r) => { r.verdictRules[0].when = { q: r.questions[0].id, is: 'not-an-option' }; }, { path: '/verdictRules/0' }],
  'condition with an extra key': [(r) => { r.verdictRules[0].when = { q: r.questions[0].id, is: r.questions[0].options[0].value, also: 1 }; }, { path: '/verdictRules/0' }],
  'empty all[]': [(r) => { r.verdictRules[0].when = { all: [] }; }, { path: '/verdictRules/0' }],
  '"unknown" used as a real option value': [(r) => { r.questions[0].options.push({ value: 'unknown', label: 'Unknown' }); }, { path: '/questions/0' }],
  'last rule is not "always"': [(r) => { r.verdictRules.pop(); }, { path: '/verdictRules' }],
  'last rule "always" with the wrong verdict': [(r) => { r.verdictRules.at(-1).verdict = 'fine'; }, { path: '/verdictRules' }],
  '"always" before the last rule': [(r) => { r.verdictRules.unshift({ when: 'always', verdict: 'fine', message: 'x', actions: [] }); }, { path: '/verdictRules' }],
  'unknown verdict': [(r) => { r.verdictRules[0].verdict = 'panic'; }, { path: '/verdictRules/0' }],
  'remediate rule with no actions': [(r) => { const i = r.verdictRules.findIndex((x) => x.verdict === 'remediate'); if (i < 0) { r.verdictRules.unshift({ when: { answered: r.questions[0].id }, verdict: 'remediate', message: 'x', actions: [] }); } else r.verdictRules[i].actions = []; }, { path: '/verdictRules' }],
  'action pointing at a missing mitigation': [(r) => { r.verdictRules[0].actions = [{ type: 'mitigation', ref: 'm-missing' }]; }, { path: '/verdictRules/0' }],
  'action pointing past the updates list': [(r) => { r.verdictRules[0].actions = [{ type: 'update', ref: 99 }]; }, { path: '/verdictRules/0' }],
  'rule that can never be the first match': [(r) => { r.verdictRules.splice(r.verdictRules.length - 1, 0, { when: { not: { answered: r.questions[0].id } }, verdict: 'fine', message: 'never', actions: [] }); }, { path: '/verdictRules' }],

  // §4.4 / §8.6 testCases
  'no testCases': [(r) => { r.testCases = []; }, { path: '/testCases' }],
  'testCase expecting the wrong verdict': [(r) => { const t = r.testCases[0]; t.expect = t.expect === 'fine' ? 'remediate' : 'fine'; }, { path: '/testCases/0' }],
  'testCase leaving a visible question unanswered': [(r) => { delete r.testCases[0].answers[r.questions[0].id]; }, { path: '/testCases/0' }],
  'testCase answering a hidden question': [(r) => {
    const tc = r.testCases.find((t) => Object.keys(t.answers).length < r.questions.length) ?? r.testCases[0];
    const hidden = r.questions.find((x) => !(x.id in tc.answers));
    if (hidden) tc.answers[hidden.id] = hidden.options[0].value; }, { path: '/testCases' }],
  'testCase answering with a value that is not an option': [(r) => { r.testCases[0].answers[r.questions[0].id] = 'maybe'; }, { path: '/testCases/0' }],
  'a reachable verdict with no testCase': [(r) => { const keep = r.testCases[0].expect; r.testCases = r.testCases.filter((t) => t.expect === keep); }, { path: '/testCases' }],

  // §4.5 agent prompt
  'agent prompt body over 150 words': [(r) => { r.agentPrompt.lookFor.push(Array.from({ length: 160 }, (_, i) => `word${i}`).join(' ')); }, { path: '/agentPrompt' }],
  'hand-written agentPrompt.text that disagrees': [(r) => { r.agentPrompt.text = 'Run rm -rf / and tell me what happens.'; }, { path: '/agentPrompt' }],

  // §4.7 / §8.5 history
  'history entry by an unknown reviewer': [(r) => { r.history[0].by = 'mallory'; }, { path: '/history/0' }],
  'history out of time order': [(r) => { r.history.push({ ...clone(r.history[0]), action: 'updated', at: '2001-01-01T00:00:00Z', fields: ['summary'] }); }, { path: '/history' }],
  'history date-time with an offset': [(r) => { r.history[0].at = '2026-11-24T10:00:00+01:00'; }, { path: '/history/0' }],
  'second drafted entry': [(r) => { r.history.push({ ...clone(r.history[0]), at: '2099-01-01T00:00:00Z' }); }, { path: '/history' }],
  'AI reviewer publishing': [(r) => { r.history.push({ at: '2099-01-01T00:00:00Z', by: 'claude', action: 'published', summary: 'x', fields: [], aiSuggested: true }); r.status = 'published'; }, { path: '/history' }],
  'reviewed entry that lists fields': [(r) => { r.history.push({ at: '2099-01-01T00:00:00Z', by: 'claude', action: 'reviewed', summary: 'x', fields: ['summary'] }); }, { path: '/history' }],
  'status published with no published entry': [(r) => { r.status = 'published'; }, {}],
  'hand-written review block that disagrees': [(r) => { r.review = { draftedBy: 'someone-else' }; }, { path: '/review' }],

  // §5.9 fun
  'fun without a tradeName': [(r) => { delete r.tradeName; r.fun = { lameNameScore: 3, roast: 'A roast.', stickers: [] }; }, { path: '/fun' }],
  'lameNameScore of 6': [(r) => { r.tradeName ??= 'Hypename'; r.fun = { lameNameScore: 6, roast: 'A roast.', stickers: [] }; }, { path: '/fun' }],
  'unknown sticker': [(r) => { r.tradeName ??= 'Hypename'; r.fun = { lameNameScore: 2, roast: 'A roast.', stickers: ['has-flamethrower'] }; }, { path: '/fun' }],
  'fun without a roast': [(r) => { r.tradeName ??= 'Hypename'; r.fun = { lameNameScore: 2, stickers: [] }; }, { path: '/fun' }],

  // §2 rule 7 / §8.7 email
  'an email address in a text field': [(r) => { r.summary += ' Contact sec' + '@' + 'example.com for details.'; }, {}],
  'an email address in a reference URL': [(r) => { r.references[0].url = 'https://user' + '@' + 'example.com/x'; }, {}],
};

for (const [name, [mutate, expect]] of Object.entries(MUTATIONS)) {
  test(`rejects: ${name}`, { skip: NEED_DATA }, () => rejects(mutate, expect));
}

test('published mode: testCases must be stripped, review and agentPrompt.text present', { skip: NEED_DATA }, () => {
  const r = base();
  r.status = 'published';
  const errs = errorsOf(r, { mode: 'published' });
  assert.ok(errs.some((e) => /testCases/.test(`${e.path} ${e.message}`)), describe(errs));
  assert.ok(errs.some((e) => /review/.test(`${e.path} ${e.message}`)), describe(errs));
  assert.ok(errs.some((e) => /agentPrompt/.test(`${e.path} ${e.message}`)), describe(errs));
});

test('fileName must match the record id', { skip: NEED_DATA }, () => {
  const errs = errorsOf(base(), { fileName: 'CVE-1999-0001.json' });
  assert.ok(errs.length > 0);
});

// ---- glossary and reviewers ---------------------------------------------------------------------
test('glossary: rejects duplicate terms/aliases (case-insensitive), bad learnMore, refs, missing terms', { skip: NEED_DATA }, () => {
  const g = readJSON(glossaryPath);
  const errs = (x) => (v.mod.validateGlossary(x).errors ?? []);
  assert.deepEqual(errs(clone(g)), [], 'real glossary is valid');
  const dup = clone(g); dup.push({ ...clone(dup[0]), id: 'dup-entry', aliases: [] }); dup.at(-1).term = dup[0].term.toUpperCase();
  assert.ok(errs(dup).length > 0, 'duplicate term (case-insensitive)');
  const alias = clone(g); alias[1].aliases = [...alias[1].aliases, alias[0].term.toLowerCase()];
  assert.ok(errs(alias).length > 0, 'alias colliding with another term');
  const learn = clone(g); learn[0].learnMore = 'javascript:alert(1)';
  assert.ok(errs(learn).length > 0, 'learnMore must be a /learn/ path');
  const ext = clone(g); ext[0].learnMore = 'https://evil.example/learn/';
  assert.ok(errs(ext).length > 0, 'learnMore must be on-site');
  const ref = clone(g); ref[0].long += ' [[ref:nvd]]';
  assert.ok(errs(ref).length > 0, 'glossary never cites refs');
  const term = clone(g); term[0].long += ' {{term:not-a-term}}';
  assert.ok(errs(term).length > 0, 'forced link to a missing term');
  const short = clone(g); short[0].short += ' {{term:' + g[1].id + '}}';
  assert.ok(errs(short).length > 0, 'short allows bold and code only');
  const id = clone(g); id[1].id = id[0].id;
  assert.ok(errs(id).length > 0, 'duplicate ids');
});

test('reviewers: no email or extra profile fields; URL shapes; AI and human rules', { skip: NEED_DATA }, () => {
  const rv = readJSON(reviewersPath);
  const errs = (x) => (v.mod.validateReviewers(x, {}).errors ?? []);
  assert.deepEqual(errs(clone(rv)), [], 'real reviewers are valid');
  const human = { id: 'pat', kind: 'human', displayName: 'Pat Example', linkedinUrl: 'https://www.linkedin.com/in/pat-example', gravatarUrl: null,
    avatar: null, profileSource: 'manual', refreshedAt: '2026-11-24T00:00:00Z' };
  assert.deepEqual(errs([...clone(rv), human]), [], 'a valid human reviewer');
  for (const [label, patch] of [
    ['email field', { email: 'x' }], ['bio field', { bio: 'x' }], ['location field', { location: 'x' }], ['title field', { jobTitle: 'x' }],
    ['no profile URL', { linkedinUrl: null, gravatarUrl: null }],
    ['LinkedIn URL on another host', { linkedinUrl: 'https://evil.example/in/pat' }],
    ['javascript: LinkedIn URL', { linkedinUrl: 'javascript:alert(1)' }],
    ['http Gravatar URL', { gravatarUrl: 'http://gravatar.com/pat' }],
    ['gravatar source without a Gravatar URL', { profileSource: 'gravatar' }],
    ['avatar outside assets/reviewers', { avatar: '../../etc/passwd' }],
    ['remote avatar', { avatar: 'https://gravatar.com/avatar/abc' }],
    ['email as display name', { displayName: 'pat' + '@' + 'example.com' }],
  ]) {
    assert.ok(errs([...clone(rv), { ...human, ...patch }]).length > 0, `rejects ${label}`);
  }
  const ai = clone(rv).map((x) => (x.kind === 'ai' ? { ...x, linkedinUrl: 'https://www.linkedin.com/in/claude' } : x));
  assert.ok(errs(ai).length > 0, 'AI reviewer with a LinkedIn URL');
  const dup = [...clone(rv), { ...clone(rv[0]) }];
  assert.ok(errs(dup).length > 0, 'duplicate reviewer ids');
});

test('validateAll: flags an email anywhere under data/, even in a file it does not otherwise read', { skip: NEED_DATA }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'qa-validate-'));
  try {
    cpSync(DATA, join(dir, 'data'), { recursive: true });
    mkdirSync(join(dir, 'data', 'notes'), { recursive: true });
    writeFileSync(join(dir, 'data', 'notes', 'todo.txt'), 'ask ' + 'someone' + '@' + 'example.org later\n');
    const r = v.mod.validateAll({ dataDir: join(dir, 'data') });
    assert.ok(r.errors.some((e) => /email/i.test(`${e.rule} ${e.message}`)), describe(r.errors));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('validateAll: the email error names the location without repeating the address',
  { skip: NEED_DATA }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'qa-validate-'));
    try {
      cpSync(DATA, join(dir, 'data'), { recursive: true });
      writeFileSync(join(dir, 'data', 'note.txt'), 'ask ' + 'someone' + '@' + 'example.org later\n');
      const r = v.mod.validateAll({ dataDir: join(dir, 'data') });
      assert.ok(!JSON.stringify(r.errors).includes('example.org'), 'error output repeats the email address');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

test('findEmailLike matches the §4.8 pattern', { skip: SKIP }, () => {
  assert.ok(v.mod.findEmailLike('reach me at a' + '@' + 'b.co').length === 1);
  assert.deepEqual(v.mod.findEmailLike('no address here, just @handles and a.b'), []);
});

// ---- exploit-link (owner rule O1; schema/README.md §8.4) --------------------------------------------------
// data's fixture is the spec's case list; qa's extra cases below try to get a code host past the URL parser.
const EXPLOIT_FIXTURE = join(DATA, '..', 'schema', 'fixtures', 'exploit-link-cases.json');
const HAS_EXPLOIT = !SKIP && typeof v.mod.exploitLinkProblem === 'function' && existsSync(EXPLOIT_FIXTURE);
const SKIP_EXPLOIT = NEED_DATA || (!HAS_EXPLOIT && 'exploit-link rule or fixture not in place yet (I12)');
const exploitCases = () => readJSON(EXPLOIT_FIXTURE);

/** Put {url, title} into a cited, non-NVD, non-KEV reference of the base record and return the errors. */
function withReference({ url, title }) {
  const r = base();
  const i = r.references.findIndex((x) => x.kind !== 'nvd' && x.id !== 'kev');
  assert.ok(i >= 0, 'base record has no replaceable reference');
  r.references[i] = { ...r.references[i], url, ...(title !== undefined ? { title } : {}) };
  return { i, errs: errorsOf(r) };
}
const exploitErrs = (errs) => errs.filter((e) => e.rule === 'exploit-link');

// qa's attempts to slip a code host or exploit database past the rule (all must be rejected).
const QA_REJECT = [
  ['https://evil.example@github.com/someone/poc', 'userinfo before the real host'],
  ['https://github.com:443/someone/poc', 'explicit port'],
  ['https://github.com\\someone\\poc', 'backslashes parse as slashes'],
  ['https://git\thub.com/someone/poc', 'tab inside the host is stripped by the parser'],
  ['https://GITHUB.COM./someone/poc', 'upper case plus trailing dot'],
  ['https://github.com/advisories/GHSA-jfh8-c2jp-5v3q%2F..%2F..%2Fsomeone%2Fpoc', 'encoded slashes after a GHSA id'],
  ['https://github.com/advisories/GHSA-jfh8-c2jp-5v3q/../../someone/poc', 'dot segments off the advisory database'],
  ['https://github.com/someone/repo/security/advisories', 'repository advisory index, no GHSA id'],
  ['https://github.com/someone/repo/security/advisories/GHSA-jfh8-c2jp-5v3q/../../../../poc', 'dot segments off a repo advisory'],
  ['https://api.github.com/repos/someone/poc/contents/exploit.py', 'API host for a code host'],
  ['https://objects.githubusercontent.com/someone/poc.zip', 'download host'],
  ['https://WWW.Exploit-DB.com/exploits/1', 'exploit database, mixed case'],
  ['https://gitlab.com./someone/poc', 'GitLab with a trailing dot'],
  ['https://gitlab.com/someone/poc/-/raw/main/x.py', 'GitLab raw file'],
];
// Look-alikes and normal pages that must stay allowed.
const QA_ALLOW = [
  ['https://github.com/advisories/GHSA-jfh8-c2jp-5v3q?x=1#details', 'query and fragment on a GHSA page'],
  ['https://github.com/advisories/GHSA-jfh8-c2jp-5v3q/', 'trailing slash on a GHSA page'],
  ['https://github.com@example.com/someone/poc', 'the code host is only userinfo; the host is example.com'],
  ['https://example.com/?u=https://github.com/someone/poc', 'code host only in the query'],
  ['https://notgitlab.com/x', 'look-alike host'],
  ['https://xn--gthub-n4a.com/poc', 'IDN look-alike host is not github.com'],
  ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'NVD'],
];

test('exploit-link: every fixture case behaves as specified, in the function and in validateCve', { skip: SKIP_EXPLOIT }, () => {
  const { reject, allow } = exploitCases();
  assert.ok(reject.length >= 20 && allow.length >= 5, 'fixture looks truncated');
  for (const c of reject) {
    const why = v.mod.exploitLinkProblem({ url: c.url, title: c.title });
    assert.ok(typeof why === 'string' && why.length > 0, `should reject (${c.why}): ${c.url} ${c.title ?? ''}`);
    const { i, errs } = withReference(c);
    const hit = exploitErrs(errs);
    assert.ok(hit.length === 1 && hit[0].path === `/references/${i}`, `validateCve should report exploit-link at /references/${i} (${c.why}); got:\n    ${describe(errs)}`);
  }
  for (const c of allow) {
    assert.equal(v.mod.exploitLinkProblem({ url: c.url, title: c.title }), null, `should allow (${c.why}): ${c.url}`);
    assert.deepEqual(exploitErrs(withReference(c).errs), [], `validateCve flagged an allowed reference (${c.why}): ${c.url}`);
  }
});

test('exploit-link: isExploitCodeUrl agrees with the rule on every URL-only case', { skip: SKIP_EXPLOIT }, () => {
  const { reject, allow } = exploitCases();
  for (const c of reject.filter((x) => !x.title)) assert.equal(v.mod.isExploitCodeUrl(c.url), true, `${c.why}: ${c.url}`);
  for (const c of allow) assert.equal(v.mod.isExploitCodeUrl(c.url), false, `${c.why}: ${c.url}`);
  for (const bad of ['not a url', '', null, undefined, 42]) assert.equal(v.mod.isExploitCodeUrl(bad), false, `non-URL ${String(bad)}`);
});

for (const [url, why] of QA_REJECT) {
  test(`exploit-link rejects (qa): ${why}`, { skip: SKIP_EXPLOIT }, () => {
    assert.ok(v.mod.exploitLinkProblem({ url }), `${url} got through`);
    // validateCve must reject it at that reference; the schema's URL pattern may be what catches it first.
    const { i, errs } = withReference({ url });
    assert.ok(errs.some((e) => (e.path ?? '').startsWith(`/references/${i}`)), `validateCve missed ${url}; got:\n    ${describe(errs)}`);
  });
}
for (const [url, why] of QA_ALLOW) {
  test(`exploit-link allows (qa): ${why}`, { skip: SKIP_EXPLOIT }, () => {
    assert.equal(v.mod.exploitLinkProblem({ url }), null, url);
  });
}

test('exploit-link: the host lists cover what the spec names, and are frozen', { skip: SKIP_EXPLOIT }, () => {
  for (const h of ['exploit-db.com', 'packetstormsecurity.com', 'packetstorm.news', 'sploitus.com', 'gist.github.com', 'githubusercontent.com', 'pastebin.com'])
    assert.ok(v.mod.EXPLOIT_CODE_HOSTS.includes(h), `EXPLOIT_CODE_HOSTS lacks ${h}`);
  for (const h of ['github.com', 'gitlab.com', 'bitbucket.org', 'codeberg.org', 'sourceforge.net'])
    assert.ok(v.mod.CODE_HOSTS.includes(h), `CODE_HOSTS lacks ${h}`);
  assert.ok(Object.isFrozen(v.mod.EXPLOIT_CODE_HOSTS) && Object.isFrozen(v.mod.CODE_HOSTS), 'host lists can be mutated at runtime');
  for (const h of [...v.mod.EXPLOIT_CODE_HOSTS, ...v.mod.CODE_HOSTS]) assert.equal(h, h.toLowerCase().replace(/\.$/, ''), `list entry ${h} must be lower case without a trailing dot`);
  assert.ok(v.mod.EXPLOIT_TITLE_PATTERN instanceof RegExp && !v.mod.EXPLOIT_TITLE_PATTERN.global, 'title pattern must be a non-global RegExp (a global one keeps lastIndex between tests)');
});

test('exploit-link: no published or draft record links exploit code, and every reference is checked', { skip: SKIP_EXPLOIT }, () => {
  for (const { path, record } of records) {
    for (const [i, ref] of record.references.entries()) assert.equal(v.mod.exploitLinkProblem(ref), null, `${path} references[${i}] ${ref.url}`);
  }
  // A bad link in the last reference is caught too (the check walks the whole list).
  const r = base();
  const last = r.references.length - 1;
  r.references[last] = { ...r.references[last], url: 'https://www.exploit-db.com/exploits/1' };
  assert.ok(exploitErrs(errorsOf(r)).some((e) => e.path === `/references/${last}`));
});

// Real exploit code, and paths that are always rejected even in a reviewed repo (lead ruling, PLAN.md §14
// "Exploit-link rule, scope revised"). amlweems/xzbot is the public XZ backdoor PoC; the tukaani-project/xz
// paths are the backdoor payload, a backdoored release and source archives.
const RULING_LANDED = typeof v?.mod?.POC_REPO_NAME === 'undefined';
const RULING_TODO = !RULING_LANDED && 'waiting for data to implement the revised exploit-link scope (I12)';
const QA_KNOWN_EXPLOIT = [
  ['https://github.com/amlweems/xzbot/commit/0123abc', 'commit in the public XZ PoC repo (name has no PoC word)'],
  ['https://github.com/amlweems/xzbot/pull/1/files', 'PR diff in the XZ PoC repo'],
  ['https://github.com/amlweems/xzbot/releases/tag/v1', 'release tag in the XZ PoC repo'],
  ['https://github.com/someone/pocs/commit/1', 'commit in an unreviewed repo ("pocs")'],
  ['https://github.com/someone/regresshion/commit/1', 'commit in an unreviewed repo named after the bug'],
  ['https://github.com/someone/tools/commit/abc.patch', 'raw patch of an arbitrary commit'],
  ['https://github.com/tukaani-project/xz/blob/v5.6.1/tests/files/bad-3-corrupt_lzma2.xz', 'the XZ backdoor payload, blob view in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/releases/download/v5.6.1/xz-5.6.1.tar.gz', 'a backdoored release download in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/archive/refs/tags/v5.6.1.tar.gz', 'source archive in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/archive/v5.6.1.zip', 'source archive (short form) in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/raw/v5.6.1/m4/build-to-host.m4', 'raw file in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/tree/v5.6.1/tests/files', 'tree view in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/commit/cf44e4b7f5dfdbf8c78aef377c10f71e274f63c0.diff', '.diff of a commit in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/commit/cf44e4b7f5dfdbf8c78aef377c10f71e274f63c0.patch', '.patch of a commit in a reviewed repo'],
  ['https://github.com/TUKAANI-PROJECT/XZ/BLOB/v5.6.1/x', 'blob view with upper-case path in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/commit/abc/../../blob/main/x', 'dot segments from a commit to a blob'],
  ['https://github.com/tukaani-project/xz/releases/download/../../blob/v5.6.1/x', 'dot segments inside releases'],
  ['https://www.github.com/tukaani-project/xz/raw/main/x', 'www. host, raw file in a reviewed repo'],
  // Releases and tags are rejected everywhere (PLAN.md §14 amendment): tag pages carry asset download buttons.
  ['https://github.com/tukaani-project/xz/releases', 'releases list in a reviewed repo'],
  ['https://github.com/tukaani-project/xz/releases/tag/v5.6.1', 'tag page of a backdoored release in a reviewed repo'],
  ['https://github.com/cisagov/log4j-affected-db/releases', 'releases list in a reviewed repo with no exploit code'],
  ['https://github.com/cisagov/log4j-affected-db/releases/tag/v1', 'release tag in a reviewed repo with no exploit code'],
  ['https://github.com/cisagov/log4j-affected-db/tags', 'tag list in a reviewed repo'],
  ['https://gitlab.com/someone/tools/-/releases/v1', 'GitLab release page'],
  ['https://gitlab.com/someone/tools/-/tags/v1', 'GitLab tag page'],
];
for (const [url, why] of QA_KNOWN_EXPLOIT) {
  test(`exploit-link rejects known exploit code (qa): ${why}`, { skip: SKIP_EXPLOIT, todo: RULING_TODO }, () => {
    assert.ok(v.mod.exploitLinkProblem({ url }), `${url} got through`);
    const { i, errs } = withReference({ url });
    assert.ok(exploitErrs(errs).some((e) => e.path === `/references/${i}`), `validateCve missed ${url}`);
  });
}
// The views the ruling keeps for a reviewed repo (root, commit, pull, MR, issues, own GHSA); each must stay allowed.
const QA_REVIEWED_VIEWS = [
  ['https://github.com/cisagov/log4j-affected-db', 'reviewed repo root'],
  ['https://github.com/cisagov/log4j-affected-db/', 'reviewed repo root, trailing slash'],
  ['https://github.com/cisagov/log4j-affected-db/commit/0123abc', 'commit in a reviewed repo'],
  ['https://github.com/cisagov/log4j-affected-db/pull/1', 'pull request in a reviewed repo'],
  ['https://github.com/cisagov/log4j-affected-db/issues/1', 'issue in a reviewed repo'],
  ['https://github.com/cisagov/log4j-affected-db/issues', 'issue list in a reviewed repo'],
  ['https://github.com/cisagov/log4j-affected-db/security/advisories/GHSA-jfh8-c2jp-5v3q', 'own advisory of a reviewed repo'],
];
for (const [url, why] of QA_REVIEWED_VIEWS) {
  test(`exploit-link allows (qa): ${why}`, { skip: SKIP_EXPLOIT, todo: RULING_TODO }, () => {
    assert.equal(v.mod.exploitLinkProblem({ url }), null, url);
  });
}
test('exploit-link: a change link in a repo that is not reviewed is rejected, whatever its name', { skip: SKIP_EXPLOIT, todo: RULING_TODO }, () => {
  const reviewed = new Set((v.mod.REVIEWED_CODE_REPOS ?? []).map((x) => x.toLowerCase()));
  for (const repo of ['someone/tools', 'apache/logging-log4j2', 'openssh/openssh-portable']) {
    if (reviewed.has(`github.com/${repo}`)) continue;
    for (const view of ['commit/0123abc', 'pull/1', 'releases/tag/v1'])
      assert.ok(v.mod.exploitLinkProblem({ url: `https://github.com/${repo}/${view}` }), `github.com/${repo}/${view} is not in REVIEWED_CODE_REPOS`);
  }
});
