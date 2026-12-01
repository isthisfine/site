// Admin-skill helpers with mocked HTTP. No test here touches the network: every fetcher gets a
// fake `fetch`, and ISTHISFINE_OFFLINE=1 (set by npm run check) makes a real call throw.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync, cpSync, readdirSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.ISTHISFINE_CONFIG_DIR = mkdtempSync(join(tmpdir(), 'itf-conf-'));

const { get, getJson, Throttle, redact, USER_AGENT } = await import('../lib/http.mjs');
const nvd = await import('../lib/nvd.mjs');
const { kevBlock, recentKev, fetchKevCatalog } = await import('../lib/kev.mjs');
const { fetchEpss, epssUrl } = await import('../lib/epss.mjs');
const grav = await import('../lib/gravatar.mjs');
const hist = await import('../lib/history.mjs');
const rec = await import('../lib/record.mjs');
const rev = await import('../lib/reviewers.mjs');
const br = await import('../lib/browse.mjs');
const { isExploitCodeUrl, exploitRuleUnavailable, REVIEWED_CODE_REPOS, changeLinks } = await import('../lib/exploit.mjs');
const { parseArgs } = await import('../itf.mjs');
const { repoRoot, workflowOf, workDir } = await import('../lib/repo.mjs');

const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4]);

/** A fake fetch: routes is [[regex, handler(url, init) → Response | object]]. Records calls. */
function fakeFetch(routes) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    for (const [re, h] of routes) {
      if (re.test(url)) {
        const r = await h(url, init);
        if (r instanceof Response) return r;
        return new Response(JSON.stringify(r), { status: 200, headers: { 'content-type': 'application/json' } });
      }
    }
    return new Response('not found', { status: 404 });
  };
  fn.calls = calls;
  return fn;
}

const metric = (source, type, version, score, vector) => ({ source, type, cvssData: { version, baseScore: score, vectorString: vector, baseSeverity: score >= 9 ? 'CRITICAL' : 'HIGH' } });
const V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const V40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';

function rawCve(over = {}) {
  return {
    id: 'CVE-2099-1000',
    vulnStatus: 'Analyzed',
    published: '2099-01-02T10:00:00.000',
    descriptions: [{ lang: 'en', value: 'A fictional bug in Example Server lets remote attackers run code.' }, { lang: 'es', value: 'x' }],
    metrics: { cvssMetricV31: [metric('psirt@example.org', 'Secondary', '3.1', 9.1, V31), metric('nvd@nist.gov', 'Primary', '3.1', 9.8, V31)] },
    weaknesses: [{ source: 'psirt@example.org', type: 'Secondary', description: [{ lang: 'en', value: 'CWE-20' }] }, { source: 'nvd@nist.gov', type: 'Primary', description: [{ lang: 'en', value: 'CWE-787' }] }],
    references: [
      { url: 'https://example.org/advisory', source: 'psirt@example.org', tags: ['Vendor Advisory'] },
      { url: 'https://lists.example.org/archives/list/announce@lists.example.org/message/X/', tags: ['Mailing List'] },
      { url: 'http://insecure.example.org/', tags: [] },
    ],
    affected: [{ source: 'psirt@example.org', affectedData: [{ vendor: 'Example', product: 'Server', versions: [{ version: '1.0', lessThan: '1.5', status: 'affected' }, { version: '1.5', status: 'unaffected' }] }] }],
    configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:example:server:*:*:*:*:*:*:*:*', versionEndExcluding: '1.5' }] }] }],
    ...over,
  };
}

// ---------------------------------------------------------------- http

test('get: generic User-Agent, 404 returned, 4xx thrown, 5xx retried, keys redacted', async () => {
  let n = 0;
  const f = fakeFetch([
    [/flaky/, () => (++n < 3 ? new Response('busy', { status: 503 }) : { ok: true })],
    [/forbidden/, () => new Response('no', { status: 403 })],
  ]);
  const noSleep = async () => {};
  assert.deepEqual(await getJson('https://x.test/flaky', { fetch: f, sleep: noSleep }), { ok: true });
  assert.equal(n, 3);
  assert.equal(await getJson('https://x.test/missing', { fetch: f }), null);
  await assert.rejects(get('https://x.test/forbidden?apiKey=SECRET', { fetch: f, sleep: noSleep }), (e) => e.status === 403 && !e.message.includes('SECRET'));
  assert.equal(f.calls[0].init.headers['User-Agent'], USER_AGENT);
  assert.ok(!/@/.test(USER_AGENT), 'no contact details in the User-Agent');
  assert.equal(redact('https://a.test/?api_key=abc&x=1'), 'https://a.test/?api_key=[redacted]&x=1');
});

test('get refuses real network calls when ISTHISFINE_OFFLINE=1', async () => {
  const prev = process.env.ISTHISFINE_OFFLINE;
  process.env.ISTHISFINE_OFFLINE = '1';
  try {
    await assert.rejects(get('https://example.invalid/'), /network disabled/);
  } finally {
    if (prev === undefined) delete process.env.ISTHISFINE_OFFLINE;
    else process.env.ISTHISFINE_OFFLINE = prev;
  }
});

test('Throttle allows `limit` calls per window, then waits', async () => {
  let t = 0;
  const slept = [];
  const th = new Throttle({ limit: 2, windowMs: 30_000, now: () => t, sleep: async (ms) => { slept.push(ms); t += ms; } });
  await th.wait();
  await th.wait();
  assert.equal(slept.length, 0);
  await th.wait();
  assert.equal(slept.length, 1);
  assert.ok(slept[0] >= 30_000);
});

// ---------------------------------------------------------------- NVD

test('official score order: NVD v3.1, NVD v4.0, CNA v3.1, CNA v4.0', () => {
  const p = (m) => nvd.pickOfficialScore(m);
  assert.deepEqual(
    { s: p(rawCve().metrics).baseScore, src: p(rawCve().metrics).source },
    { s: 9.8, src: 'nvd' },
  );
  assert.equal(p({ cvssMetricV40: [metric('nvd@nist.gov', 'Primary', '4.0', 9.3, V40)], cvssMetricV31: [metric('psirt@example.org', 'Secondary', '3.1', 8.1, V31)] }).source, 'nvd');
  const cna = p({ cvssMetricV31: [metric('psirt@example.org', 'Secondary', '3.1', 8.1, V31)], cvssMetricV40: [metric('psirt@example.org', 'Secondary', '4.0', 9.0, V40)] });
  assert.deepEqual([cna.version, cna.source], ['3.1', 'cna']);
  assert.equal(p({ cvssMetricV40: [metric('psirt@example.org', 'Secondary', '4.0', 9.0, V40)] }).version, '4.0');
  assert.equal(p({ cvssMetricV30: [metric('nvd@nist.gov', 'Primary', '3.0', 9.8, 'CVSS:3.0/AV:N')] }), null);
  assert.equal(p({ ssvcV203: [{ source: 'x' }] }), null, 'non-CVSS metric blocks are ignored');
});

test('normalizeCve keeps no email-bearing fields and drops email-like URLs', () => {
  const n = nvd.normalizeCve(rawCve());
  assert.equal(n.description, 'A fictional bug in Example Server lets remote attackers run code.');
  assert.deepEqual(n.cwe, ['CWE-787'], 'NVD primary CWE wins');
  assert.deepEqual(n.references.map((r) => r.url), ['https://example.org/advisory']);
  assert.equal(n.publishedAt, '2099-01-02');
  const { sourceIdentifier, ...rest } = n.score;
  assert.ok(!JSON.stringify({ ...n, score: rest }).includes('@'), 'only score.sourceIdentifier may hold an email, for the CNA-name lookup');
  assert.equal(n.affectedHints[0].versions, '≥ 1.0 < 1.5');
  assert.equal(n.affectedHints[1].versions, '< 1.5');
});

test('cveVersionRange formats CVE 5 version entries', () => {
  assert.equal(nvd.cveVersionRange({ version: '0', lessThan: '2.17.1' }), '< 2.17.1');
  assert.equal(nvd.cveVersionRange({ version: '8.5p1', lessThanOrEqual: '9.7p1' }), '≥ 8.5p1 ≤ 9.7p1');
  assert.equal(nvd.cveVersionRange({ version: '1.3.2', lessThan: '1.3.2' }), '< 1.3.2');
  assert.equal(nvd.cveVersionRange({ version: '5.6.0' }), '5.6.0');
  assert.equal(nvd.cveVersionRange({ version: '*' }), null);
});

test('eligibility: no override below 7.5, rejected, unscored, v3.0-only', () => {
  assert.equal(nvd.eligibility(nvd.normalizeCve(rawCve())).eligible, true);
  const low = nvd.eligibility(nvd.normalizeCve(rawCve({ metrics: { cvssMetricV31: [metric('nvd@nist.gov', 'Primary', '3.1', 7.4, V31)] } })));
  assert.equal(low.eligible, false);
  assert.match(low.reason, /7\.4.*below.*7\.5.*no override/i);
  assert.equal(nvd.eligibility(nvd.normalizeCve(rawCve({ metrics: { cvssMetricV31: [metric('nvd@nist.gov', 'Primary', '3.1', 7.5, V31)] } }))).eligible, true, '7.5 itself is in');
  assert.match(nvd.eligibility(nvd.normalizeCve(rawCve({ vulnStatus: 'Rejected' }))).reason, /rejected/i);
  assert.match(nvd.eligibility(nvd.normalizeCve(rawCve({ metrics: {} }))).reason, /no|neither/i);
  assert.match(nvd.eligibility(nvd.normalizeCve(rawCve({ metrics: { cvssMetricV30: [metric('nvd@nist.gov', 'Primary', '3.0', 9.8, 'CVSS:3.0/AV:N')] } }))).reason, /v3\.0/);
  assert.equal(nvd.eligibility(null).eligible, false);
});

test('fetchCve sends apiKey as a header, never in the URL; queries page and dedupe', async () => {
  const f = fakeFetch([
    [/cveId=CVE-2099-1000/, () => ({ vulnerabilities: [{ cve: rawCve() }] })],
    [/cvssV3Severity=HIGH/, (u) => (new URL(u).searchParams.get('startIndex') === '0' ? { resultsPerPage: 1, totalResults: 2, vulnerabilities: [{ cve: rawCve() }] } : { resultsPerPage: 1, totalResults: 2, vulnerabilities: [{ cve: rawCve({ id: 'CVE-2099-1001' }) }] })],
    [/cvssV3Severity=CRITICAL/, () => ({ resultsPerPage: 1, totalResults: 1, vulnerabilities: [{ cve: rawCve() }] })],
    [/cvssV4Severity/, () => ({ resultsPerPage: 0, totalResults: 0, vulnerabilities: [] })],
    [/source\/2\.0/, () => ({ sources: [{ name: 'Example PSIRT', contactEmail: 'psirt@example.org' }] })],
  ]);
  const cve = await nvd.fetchCve('CVE-2099-1000', { fetch: f, apiKey: 'K' });
  assert.equal(cve.id, 'CVE-2099-1000');
  assert.equal(f.calls[0].init.headers.apiKey, 'K');
  assert.ok(!f.calls[0].url.includes('K&') && !/apiKey=/.test(f.calls[0].url));
  const recent = await nvd.fetchRecentSevere({ days: 7, now: new Date('2099-01-08T00:00:00Z'), fetch: f });
  assert.deepEqual(recent.map((c) => c.id).sort(), ['CVE-2099-1000', 'CVE-2099-1001']);
  assert.ok(f.calls.some((c) => /pubStartDate=2099-01-01T00%3A00%3A00.000Z/.test(c.url)));
  assert.equal(await nvd.fetchSourceName('psirt@example.org', { fetch: f }), 'Example PSIRT');
});

test('exploit-link filter is the validator\'s rule (PLAN.md §14, scope revised)', () => {
  assert.equal(exploitRuleUnavailable(), null, 'schema/validate.mjs loads');
  const drop = [
    'https://www.exploit-db.com/exploits/50592',
    'https://packetstormsecurity.com/files/165225/Apache-Log4j2-2.14.1-Remote-Code-Execution.html',
    'https://gist.github.com/someone/abc123',
    'https://raw.githubusercontent.com/x/y/main/exploit.py',
    'https://pastebin.com/raw/abc',
    'https://github.com/zgzhang/cve-2024-6387-poc',
    'https://github.com/someone/log4shell-exploit/commit/abc123',
    'https://github.com/example/server',
    'https://github.com/example/server/blob/main/test.py',
    'https://gitlab.com/example/server/-/issues/1',
    // Not on the reviewed list, so even fix links are dropped (PLAN.md §14, scope revised).
    'https://github.com/apache/logging-log4j2/pull/608',
    'https://github.com/webmproject/libwebp/commit/902bc9190331343b2017211debcec8d2ab87e17a',
    'https://github.com/webmproject/libwebp/releases/tag/v1.3.2',
  ];
  for (const u of drop) assert.equal(isExploitCodeUrl(u), true, u);
  const keep = [
    'https://github.com/advisories/GHSA-jfh8-c2jp-5v3q',
    'https://github.com/apache/logging-log4j2/security/advisories/GHSA-7rjr-3q55-vv33',
    'https://example.github.io/blog/cve-writeup',
    'https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt',
    'not a url',
  ];
  for (const u of keep) assert.equal(isExploitCodeUrl(u), false, u);
  // Reviewed repos: safe views are allowed; file, raw, tree, download, archive and diff views never are.
  assert.ok(REVIEWED_CODE_REPOS.length > 0, 'data exports a reviewed-repo allowlist');
  for (const repo of REVIEWED_CODE_REPOS) {
    for (const view of ['', '/commit/0123456789abcdef', '/pull/12', '/issues/1', '/security/advisories/GHSA-abcd-efgh-ijkl']) {
      assert.equal(isExploitCodeUrl(`https://${repo}${view}`), false, `${repo}${view}`);
    }
    for (const view of ['/releases', '/releases/tag/v1.0.0', '/blob/main/README.md', '/raw/main/x.sh', '/tree/main/tests', '/releases/download/v1.0.0/x.tar.gz', '/archive/refs/tags/v1.0.0.tar.gz', '/commit/0123456789abcdef.patch', '/commit/0123456789abcdef.diff']) {
      assert.equal(isExploitCodeUrl(`https://${repo}${view}`), true, `${repo}${view}`);
    }
  }
  const n = nvd.normalizeCve(rawCve({ references: [
    { url: 'https://example.org/advisory', tags: ['Vendor Advisory'] },
    { url: 'https://www.exploit-db.com/exploits/1', tags: ['Exploit'] },
    { url: 'https://github.com/someone/cve-2099-1000-poc', tags: [] },
  ] }));
  assert.deepEqual(n.references.map((r) => r.url), ['https://example.org/advisory']);
  assert.deepEqual(n.dropped, { emailLike: 0, exploitCode: 2 });
  assert.match(rec.scaffold(n, { kev: { listed: false, dateAdded: null, checkedAt: '2099-01-04' } }).thin.join(' '), /2 NVD reference\(s\) were left out under the site's exploit-link rule/);
});

test('commit, PR and MR links are flagged for a fix-or-revert check', () => {
  const refs = [
    { id: 'xz-fix', url: 'https://github.com/tukaani-project/xz/commit/0123456789abcdef' },
    { id: 'gl-mr', url: 'https://gitlab.com/group/project/-/merge_requests/7' },
    { id: 'pr', url: 'https://github.com/owner/repo/pull/3' },
    { id: 'issue', url: 'https://github.com/owner/repo/issues/3' },
    { id: 'root', url: 'https://github.com/owner/repo' },
    { id: 'ghsa', url: 'https://github.com/advisories/GHSA-jfh8-c2jp-5v3q' },
    { id: 'vendor', url: 'https://example.org/commit/abc' },
  ];
  assert.deepEqual(changeLinks(refs).map((r) => r.id), ['xz-fix', 'gl-mr', 'pr']);
});

test('agrees with the validator on every exploit-link fixture (schema/fixtures/exploit-link-cases.json)', () => {
  const file = new URL('../../../schema/fixtures/exploit-link-cases.json', import.meta.url);
  if (!existsSync(file)) return;
  const cases = JSON.parse(readFileSync(file, 'utf8'));
  for (const c of cases.reject) assert.equal(isExploitCodeUrl(c.url, c.title), true, `${c.url} (${c.why})`);
  for (const c of cases.allow) assert.equal(isExploitCodeUrl(c.url, c.title), false, `${c.url} (${c.why})`);
});

// ---------------------------------------------------------------- KEV, EPSS

test('KEV block and recent additions', async () => {
  const f = fakeFetch([[/known_exploited/, () => ({ catalogVersion: '1', dateReleased: 'x', vulnerabilities: [{ cveID: 'CVE-1', dateAdded: '2099-01-01' }, { cveID: 'CVE-2', dateAdded: '2098-01-01' }] })]]);
  const cat = await fetchKevCatalog({ fetch: f });
  const now = new Date('2099-01-10T00:00:00Z');
  assert.deepEqual(kevBlock(cat, 'CVE-1', now), { listed: true, dateAdded: '2099-01-01', checkedAt: '2099-01-10' });
  assert.deepEqual(kevBlock(cat, 'CVE-9', now), { listed: false, dateAdded: null, checkedAt: '2099-01-10' });
  assert.deepEqual(recentKev(cat, { days: 30, now }).map((v) => v.cveID), ['CVE-1']);
});

test('EPSS is fetched in batches of 50 and returned as numbers', async () => {
  const f = fakeFetch([[/epss/, (u) => ({ data: new URL(u).searchParams.get('cve').split(',').map((c) => ({ cve: c, epss: '0.5', percentile: '0.9' })) })]]);
  const ids = Array.from({ length: 120 }, (_, i) => `CVE-2099-${1000 + i}`);
  const m = await fetchEpss(ids, { fetch: f });
  assert.equal(f.calls.length, 3);
  assert.equal(m.size, 120);
  assert.equal(m.get('CVE-2099-1000').percentile, 0.9);
  assert.equal(epssUrl('CVE-2099-1'), 'https://api.first.org/data/v1/epss?cve=CVE-2099-1');
});

// ---------------------------------------------------------------- Gravatar, reviewers

test('Gravatar URLs normalise; profile keeps only name and avatar', async () => {
  assert.equal(grav.normalizeGravatarUrl('en.gravatar.com/jane'), 'https://gravatar.com/jane');
  assert.equal(grav.normalizeGravatarUrl('https://gravatar.com/avatar/abc'), null);
  assert.equal(grav.normalizeGravatarUrl('https://evil.test/gravatar.com/x'), null);
  const f = fakeFetch([[/v3\/profiles\/jane/, () => ({ display_name: 'Jane Q', avatar_url: 'https://0.gravatar.com/avatar/abc123', profile_url: 'https://gravatar.com/jane', location: 'Somewhere', description: 'bio', job_title: 'x' })]]);
  const p = await grav.fetchProfile('jane', { fetch: f });
  assert.deepEqual(p, { displayName: 'Jane Q', avatarUrl: 'https://0.gravatar.com/avatar/abc123', profileUrl: 'https://gravatar.com/jane' });
  assert.equal(await grav.fetchProfile('nobody', { fetch: f }), null);
  const bad = fakeFetch([[/profiles/, () => ({ display_name: 'X', avatar_url: 'https://evil.test/avatar/1' })]]);
  assert.equal((await grav.fetchProfile('x', { fetch: bad })).avatarUrl, null, 'only gravatar.com avatars are downloaded');
});

test('avatar download: 160 px, d=404, JPEG only (conversion is injectable)', async () => {
  const f = fakeFetch([
    [/avatar\/jpg/, () => new Response(JPEG, { status: 200 })],
    [/avatar\/png/, () => new Response(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]), { status: 200 })],
  ]);
  const a = await grav.downloadAvatar('https://0.gravatar.com/avatar/jpg', { fetch: f });
  assert.ok(a.jpeg.equals(JPEG));
  assert.match(f.calls[0].url, /\?s=160&d=404$/);
  assert.equal((await grav.downloadAvatar('https://0.gravatar.com/avatar/png', { fetch: f, convert: () => null })).jpeg, null);
  assert.ok((await grav.downloadAvatar('https://0.gravatar.com/avatar/png', { fetch: f, convert: () => JPEG })).jpeg.equals(JPEG));
  assert.match((await grav.downloadAvatar('https://0.gravatar.com/avatar/none', { fetch: f })).reason, /no avatar/);
});

function tempRepo(reviewers = [{ id: 'claude', kind: 'ai', displayName: 'Claude (AI agent team)', linkedinUrl: null, gravatarUrl: null, avatar: null, profileSource: 'manual', refreshedAt: '2026-11-24T00:00:00Z' }]) {
  const root = mkdtempSync(join(tmpdir(), 'itf-repo-'));
  mkdirSync(join(root, 'data', 'cves'), { recursive: true });
  mkdirSync(join(root, 'site'), { recursive: true });
  writeFileSync(join(root, 'data', 'reviewers.json'), JSON.stringify(reviewers));
  return root;
}

test('registration stores only public profile fields; LinkedIn-only needs a typed name', async () => {
  const root = tempRepo();
  try {
    const f = fakeFetch([
      [/v3\/profiles\/jane/, () => ({ display_name: 'Jane Q', avatar_url: 'https://0.gravatar.com/avatar/abc', location: 'x', description: 'bio' })],
      [/avatar\/abc/, () => new Response(JPEG, { status: 200 })],
    ]);
    const { reviewer } = await rev.registerReviewer(root, { gravatarUrl: 'gravatar.com/jane', linkedinUrl: 'linkedin.com/in/jane-q', fetch: f, now: new Date('2099-01-01T00:00:00Z') });
    assert.deepEqual(reviewer, { id: 'jane', kind: 'human', displayName: 'Jane Q', linkedinUrl: 'https://www.linkedin.com/in/jane-q', gravatarUrl: 'https://gravatar.com/jane', avatar: 'assets/reviewers/jane.jpg', profileSource: 'gravatar', refreshedAt: '2099-01-01T00:00:00Z' });
    assert.ok(readFileSync(join(root, 'site', 'assets', 'reviewers', 'jane.jpg')).equals(JPEG));
    const saved = JSON.parse(readFileSync(join(root, 'data', 'reviewers.json'), 'utf8'));
    assert.ok(!JSON.stringify(saved).match(/bio|location|@/));
    await assert.rejects(rev.registerReviewer(root, { linkedinUrl: 'https://www.linkedin.com/in/sam' }), /display name/);
    const { reviewer: sam } = await rev.registerReviewer(root, { linkedinUrl: 'https://www.linkedin.com/in/sam', displayName: 'Sam' });
    assert.deepEqual([sam.id, sam.avatar, sam.profileSource], ['sam', null, 'manual']);
    await assert.rejects(rev.registerReviewer(root, {}), /required/);
    await assert.rejects(rev.registerReviewer(root, { linkedinUrl: 'https://example.org/in/x', displayName: 'X' }), /LinkedIn/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('refresh writes only changes, and keeps the saved copy when Gravatar fails', async () => {
  const base = { kind: 'human', linkedinUrl: null, avatar: 'assets/reviewers/jane.jpg', profileSource: 'gravatar', refreshedAt: '2099-01-01T00:00:00Z' };
  const root = tempRepo([
    { id: 'jane', displayName: 'Jane Q', gravatarUrl: 'https://gravatar.com/jane', ...base },
    { id: 'gone', displayName: 'Gone', gravatarUrl: 'https://gravatar.com/gone', ...base, avatar: null },
  ]);
  try {
    mkdirSync(join(root, 'site', 'assets', 'reviewers'), { recursive: true });
    writeFileSync(join(root, 'site', 'assets', 'reviewers', 'jane.jpg'), JPEG);
    const same = fakeFetch([
      [/v3\/profiles\/jane/, () => ({ display_name: 'Jane Q', avatar_url: 'https://0.gravatar.com/avatar/abc' })],
      [/avatar\/abc/, () => new Response(JPEG, { status: 200 })],
    ]);
    const before = readFileSync(join(root, 'data', 'reviewers.json'), 'utf8');
    const r1 = await rev.refreshReviewers(root, { fetch: same, now: new Date('2099-02-01T00:00:00Z') });
    assert.deepEqual(r1.changed, []);
    assert.equal(readFileSync(join(root, 'data', 'reviewers.json'), 'utf8'), before, 'nothing written when nothing changed');
    assert.match(r1.warnings.join('\n'), /gone: the Gravatar profile is gone/);
    const renamed = fakeFetch([
      [/v3\/profiles\/jane/, () => ({ display_name: 'Jane Quinn', avatar_url: 'https://0.gravatar.com/avatar/abc' })],
      [/avatar\/abc/, () => new Response(JPEG, { status: 200 })],
      [/v3\/profiles\/gone/, () => new Response('down', { status: 500 })],
    ]);
    const r2 = await rev.refreshReviewers(root, { fetch: renamed, now: new Date('2099-02-01T00:00:00Z') });
    assert.deepEqual(r2.changed, ['jane']);
    const saved = JSON.parse(readFileSync(join(root, 'data', 'reviewers.json'), 'utf8'));
    assert.equal(saved[0].displayName, 'Jane Quinn');
    assert.equal(saved[0].refreshedAt, '2099-02-01T00:00:00Z');
    assert.equal(saved[1].refreshedAt, '2099-01-01T00:00:00Z');
    assert.match(r2.warnings.join('\n'), /gone: Gravatar unreachable/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('reviewer ids and LinkedIn URLs', () => {
  assert.equal(rev.reviewerId('Zoë O’Brien'), 'zoe-o-brien');
  assert.equal(rev.reviewerId('jane', new Set(['jane'])), 'jane-2');
  assert.equal(rev.normalizeLinkedinUrl('https://uk.linkedin.com/in/jane-q/?trk=x'), 'https://www.linkedin.com/in/jane-q');
  assert.equal(rev.normalizeLinkedinUrl('https://linkedin.com/company/x'), null);
});

// ---------------------------------------------------------------- history, records

test('history entries: second precision, kept in time order, fields diffed', () => {
  const e = hist.makeEntry({ by: 'jane', action: 'reviewed', summary: ' Checked; no changes. ', at: new Date('2099-01-01T10:00:00.123Z') });
  assert.deepEqual(e, { at: '2099-01-01T10:00:00Z', by: 'jane', action: 'reviewed', summary: 'Checked; no changes.', fields: [] });
  assert.throws(() => hist.makeEntry({ by: 'jane', action: 'deleted', summary: 'x' }), /unknown/);
  assert.throws(() => hist.makeEntry({ by: 'jane', action: 'reviewed', summary: '' }), /summary/);
  const r = hist.appendHistory({ history: [{ at: '2099-01-01T10:00:00Z' }] }, { ...e, at: '2099-01-01T09:00:00Z' });
  assert.equal(r.history[1].at, '2099-01-01T10:00:01Z', 'clock skew never breaks the order');
  assert.deepEqual(hist.changedFields({ title: 'a', assessment: { reality: 'x', impact: ['rce'] }, history: [1] }, { title: 'b', assessment: { reality: 'y', impact: ['rce'] }, history: [2] }), ['assessment.reality', 'title']);
  assert.ok(hist.makeEntry({ by: 'j', action: 'updated', summary: 's', aiSuggested: true }).aiSuggested);
});

test('requireSecondReviewer counts humans only', () => {
  const reviewers = [{ id: 'claude', kind: 'ai' }, { id: 'jane', kind: 'human' }, { id: 'sam', kind: 'human' }];
  const r = { history: [{ by: 'claude', action: 'drafted' }] };
  assert.match(hist.secondReviewerProblem(r, 'jane', reviewers), /second person/);
  assert.equal(hist.secondReviewerProblem({ history: [...r.history, { by: 'sam', action: 'reviewed' }] }, 'jane', reviewers), null);
  assert.match(hist.secondReviewerProblem({ history: [{ by: 'jane', action: 'drafted' }] }, 'jane', reviewers), /second person/);
});

test('scaffold pre-fills only official facts and marks every judgment field TODO', () => {
  const n = nvd.normalizeCve(rawCve());
  const w = rec.scaffold(n, { kev: { listed: true, dateAdded: '2099-01-03', checkedAt: '2099-01-04' } });
  assert.deepEqual(w.record.official.cvss, { version: '3.1', baseScore: 9.8, vector: V31, source: 'nvd', sourceName: 'NVD' });
  assert.equal(w.record.status, 'draft');
  assert.equal(w.record.assessment.exploitMaturity, 'exploited-in-the-wild');
  assert.deepEqual(w.record.references.map((r) => r.id), ['nvd', 'cisa-kev']);
  assert.equal(w.record.epssUrl, 'https://api.first.org/data/v1/epss?cve=CVE-2099-1000');
  const left = rec.todos(w.record);
  for (const p of ['/title', '/summary', '/assessment/headline', '/assessment/reality', '/assessment/takeaway', '/assessment/access']) assert.ok(left.includes(p), p);
  assert.ok(!JSON.stringify(w).includes('@'), 'no email-like strings in the work file');
  assert.equal(w.suggestions.references[0].kind, 'vendor');
  const cna = rec.scaffold({ ...n, score: { ...n.score, source: 'cna' } }, { kev: { listed: false, dateAdded: null, checkedAt: '2099-01-04' }, cnaName: 'Example PSIRT' });
  assert.equal(cna.record.official.cvss.sourceName, 'Example PSIRT');
  assert.match(cna.thin.join(' '), /CNA/);
  assert.deepEqual(Object.keys(rec.orderKeys({ history: [], id: 'x', _scratch: 1, schemaVersion: 1 })), ['schemaVersion', 'id', 'history']);
});

// ---------------------------------------------------------------- browse, CLI

test('browse rows: KEV first, then EPSS percentile, then score; filter and paging', () => {
  const rows = [
    { id: 'CVE-A', kev: false, score: 9.8, vendorProduct: 'Acme / Web', blurb: 'web thing' },
    { id: 'CVE-B', kev: true, score: 7.5, vendorProduct: 'Linux / Linux', blurb: 'kernel' },
    { id: 'CVE-C', kev: false, score: 8.0, vendorProduct: 'Acme / Mail', blurb: 'mail' },
  ];
  const epss = new Map([['CVE-A', { percentile: 0.1 }], ['CVE-C', { percentile: 0.9 }]]);
  assert.deepEqual(br.sortRows(rows, epss).map((r) => r.id), ['CVE-B', 'CVE-C', 'CVE-A']);
  assert.deepEqual(br.filterRows(rows, 'acme').map((r) => r.id), ['CVE-A', 'CVE-C']);
  const many = Array.from({ length: 45 }, (_, i) => ({ id: `CVE-${i}` }));
  assert.deepEqual([br.pageOf(many, 3).rows.length, br.pageOf(many, 3).pages, br.pageOf(many, 9).page], [5, 3, 3]);
  assert.ok(br.blurb('x '.repeat(200)).length <= 140);
});

const REAL_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const ITF = fileURLToPath(new URL('../itf.mjs', import.meta.url));

/** sha256 of every file under dir, keyed by relative path. */
function snapshot(dir) {
  const out = {};
  const walk = (d) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[p.slice(dir.length)] = createHash('sha256').update(readFileSync(p)).digest('hex');
    }
  };
  walk(dir);
  return out;
}

/** A minimal isthisfine repo in a temp dir: PLAN.md, the real schema/ and site JS, and fixture data/. */
function tempCopy() {
  const root = mkdtempSync(join(tmpdir(), 'itf-copy-'));
  writeFileSync(join(root, 'PLAN.md'), '# temp copy for tests\n');
  cpSync(join(REAL_ROOT, 'schema'), join(root, 'schema'), { recursive: true });
  cpSync(join(REAL_ROOT, 'tools', 'test', 'fixtures', 'data'), join(root, 'data'), { recursive: true });
  // schema/validate.mjs imports the browser's pure modules (markup.js, engine.js).
  cpSync(join(REAL_ROOT, 'site', 'assets', 'js'), join(root, 'site', 'assets', 'js'), { recursive: true });
  return root;
}

const runItf = (args, { cwd, conf }) =>
  spawnSync(process.execPath, [ITF, ...args], { cwd, encoding: 'utf8', env: { ...process.env, ISTHISFINE_CONFIG_DIR: conf, ISTHISFINE_OFFLINE: '1' } });

test('itf run from a temp copy writes only inside that copy; the real data/ is untouched', () => {
  const realData = join(REAL_ROOT, 'data');
  const realAvatars = join(REAL_ROOT, 'site', 'assets', 'reviewers');
  const before = { data: snapshot(realData), avatars: existsSync(realAvatars) ? snapshot(realAvatars) : {} };
  const copy = tempCopy();
  const conf = mkdtempSync(join(tmpdir(), 'itf-conf-'));
  const notRepo = mkdtempSync(join(tmpdir(), 'itf-notrepo-'));
  try {
    // From a directory that isn't a repo: refuse, never fall back to the clone the script lives in.
    let r = runItf(['register', '--linkedin', 'https://www.linkedin.com/in/tmp-admin', '--name', 'Tmp Admin'], { cwd: notRepo, conf });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /No isthisfine repo/);
    assert.equal(existsSync(join(conf, 'identity.json')), false);

    // From inside the copy (a subdirectory works too): register, then save a new draft.
    r = runItf(['register', '--linkedin', 'https://www.linkedin.com/in/tmp-admin', '--name', 'Tmp Admin'], { cwd: join(copy, 'data'), conf });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const rec = JSON.parse(readFileSync(join(copy, 'data', 'cves', 'CVE-2099-0001.json'), 'utf8'));
    rec.id = 'CVE-2099-0009';
    rec.epssUrl = 'https://api.first.org/data/v1/epss?cve=CVE-2099-0009';
    rec.references = rec.references.map((x) => (x.kind === 'nvd' ? { ...x, url: 'https://nvd.nist.gov/vuln/detail/CVE-2099-0009' } : x));
    rec.status = 'draft';
    delete rec.history;
    writeFileSync(join(conf, 'work.json'), JSON.stringify({ record: rec }));
    r = runItf(['save', join(conf, 'work.json'), '--summary', 'Temp-copy test draft.', '--fix-links-confirmed'], { cwd: copy, conf });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(existsSync(join(copy, 'data', 'cves', 'CVE-2099-0009.json')));
    assert.ok(readFileSync(join(copy, 'data', 'reviewers.json'), 'utf8').includes('tmp-admin'));

    // publish is an admin step: refused from the repo root or contribute/, allowed from admin/.
    mkdirSync(join(copy, 'contribute'));
    mkdirSync(join(copy, 'admin'));
    for (const cwd of [copy, join(copy, 'contribute')]) {
      r = runItf(['publish', 'CVE-2099-0009', '--summary', 'Should be refused.'], { cwd, conf });
      assert.equal(r.status, 64, r.stdout + r.stderr);
      assert.match(r.stderr, /admin step/);
    }
    assert.equal(JSON.parse(readFileSync(join(copy, 'data', 'cves', 'CVE-2099-0009.json'), 'utf8')).status, 'draft');
    r = runItf(['publish', 'CVE-2099-0009', '--summary', 'Reviewed and published.'], { cwd: join(copy, 'admin'), conf });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(JSON.parse(readFileSync(join(copy, 'data', 'cves', 'CVE-2099-0009.json'), 'utf8')).status, 'published');

    // An explicit --root that isn't a repo is refused too.
    r = runItf(['whoami', '--root', notRepo], { cwd: copy, conf });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /not an isthisfine repo/);
  } finally {
    for (const d of [copy, conf, notRepo]) rmSync(d, { recursive: true, force: true });
  }
  assert.deepEqual(snapshot(realData), before.data, 'real data/ changed');
  assert.deepEqual(existsSync(realAvatars) ? snapshot(realAvatars) : {}, before.avatars, 'real site/assets/reviewers/ changed');
});

test('repoRoot: explicit path is final; otherwise the nearest repo above cwd', () => {
  const notRepo = mkdtempSync(join(tmpdir(), 'itf-notrepo-'));
  const copy = tempCopy();
  try {
    assert.throws(() => repoRoot(notRepo), /not an isthisfine repo/);
    assert.throws(() => repoRoot(undefined, notRepo), /No isthisfine repo/);
    assert.equal(repoRoot(copy), copy);
    assert.equal(repoRoot(undefined, join(copy, 'data')), copy);
  } finally {
    rmSync(notRepo, { recursive: true, force: true });
    rmSync(copy, { recursive: true, force: true });
  }
});

test('work files live in the workflow folder: admin/.work from inside admin/, else contribute/.work', () => {
  const root = join(tmpdir(), 'itf-root');
  assert.equal(workflowOf(root, join(root, 'admin')), 'admin');
  assert.equal(workflowOf(root, join(root, 'admin', 'x')), 'admin');
  assert.equal(workflowOf(root, join(root, 'administrivia')), 'contribute');
  assert.equal(workflowOf(root, join(root, 'contribute')), 'contribute');
  assert.equal(workflowOf(root, root), 'contribute');
  const saved = process.env.ISTHISFINE_WORK_DIR;
  delete process.env.ISTHISFINE_WORK_DIR;
  try {
    assert.equal(workDir(root, join(root, 'admin')), join(root, 'admin', '.work'));
    assert.equal(workDir(root, join(root, 'contribute')), join(root, 'contribute', '.work'));
  } finally {
    if (saved !== undefined) process.env.ISTHISFINE_WORK_DIR = saved;
  }
});

test('parseArgs', () => {
  assert.deepEqual(parseArgs(['save', 'w.json', '--summary', 'Did a thing', '--ai', '--page=2']), { _: ['save', 'w.json'], flags: { summary: 'Did a thing', ai: true, page: '2' } });
});

test('config.json defaults (requireSecondReviewer off in v1)', () => {
  const cfg = JSON.parse(readFileSync(new URL('../config.json', import.meta.url), 'utf8'));
  assert.equal(cfg.requireSecondReviewer, false);
  assert.equal(cfg.minOfficialScore, 7.5);
  for (const f of ['contribute/AGENTS.md', 'contribute/CLAUDE.md', 'admin/AGENTS.md', 'admin/CLAUDE.md']) assert.ok(existsSync(join(REAL_ROOT, f)), `${f} is missing`);
});
