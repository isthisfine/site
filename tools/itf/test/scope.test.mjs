// The contribution allowlist (PLAN.md §8.7): what `itf scope` and `itf pr-check` accept and reject.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkScope, parseRawDiff, rejectionComment, allowedLabels } from '../lib/scope.mjs';
import { commitChanges, commitReader, worktreeChanges, worktreeReader } from '../lib/git.mjs';

const J = (v) => Buffer.from(`${JSON.stringify(v, null, 2)}\n`);
const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0x10]);
const BASE_REVIEWERS = [{ id: 'claude', kind: 'ai' }, { id: 'admin-amy', kind: 'human', avatar: null }, { id: 'bob', kind: 'human', avatar: null }];
const NEW_ME = { id: 'alice', kind: 'human', displayName: 'Alice', avatar: 'assets/reviewers/alice.jpg' };
const draft = (id = 'CVE-2099-0001', by = 'alice', extra = {}) => ({ id, status: 'draft', history: [{ at: '2026-12-01T00:00:00Z', by, action: 'drafted', summary: 'x', fields: ['*'] }], ...extra });
const PUBLISHED = { id: 'CVE-2099-0002', status: 'published', title: 'old', history: [{ by: 'claude', action: 'drafted' }, { by: 'admin-amy', action: 'published' }] };

/** Run checkScope over a { path: { status, mode?, base?, head? } } description. */
function scope(files, { adminIds = ['admin-amy'] } = {}) {
  const base = { 'data/reviewers.json': J(BASE_REVIEWERS), 'data/cves/CVE-2099-0002.json': J(PUBLISHED) };
  const head = { ...base };
  const changes = [];
  for (const [path, f] of Object.entries(files)) {
    changes.push({ status: f.status ?? 'A', oldMode: f.status === 'A' ? '000000' : '100644', newMode: f.mode ?? '100644', path });
    if (f.head !== undefined) head[path] = f.head;
    if (f.status === 'D') delete head[path];
  }
  return checkScope({ changes, readBase: (p) => base[p] ?? null, readHead: (p) => head[p] ?? null, adminIds });
}
const firstContribution = (extra = {}) => ({
  'data/cves/CVE-2099-0001.json': { head: J(draft()) },
  'data/reviewers.json': { status: 'M', head: J([...BASE_REVIEWERS, NEW_ME]) },
  'site/assets/reviewers/alice.jpg': { head: JPEG },
  ...extra,
});

test('a first contribution (draft + new reviewer + avatar) is in scope', () => {
  const r = scope(firstContribution());
  assert.deepEqual(r.violations, []);
  assert.deepEqual(r.records, ['CVE-2099-0001']);
  assert.deepEqual(r.newReviewers, ['alice']);
  assert.deepEqual(r.authors, ['alice']);
});

test('an update to a published record by a returning contributor, with its generated files, is in scope', () => {
  const next = { ...PUBLISHED, title: 'new', history: [...PUBLISHED.history, { by: 'bob', action: 'updated', fields: ['title'] }] };
  const r = scope({
    'data/cves/CVE-2099-0002.json': { status: 'M', head: J(next) },
    'site/cve/CVE-2099-0002/index.html': { status: 'M', head: Buffer.from('<p>') },
    'site/cves/CVE-2099-0002.json': { status: 'M', head: Buffer.from('{}') },
    'site/cves/CVE-2099-0002.xml': { status: 'M', head: Buffer.from('<x/>') },
    'site/cves/index.json': { status: 'M', head: Buffer.from('[]') },
    'site/feed.xml': { status: 'M', head: Buffer.from('<x/>') },
    'site/sitemap.xml': { status: 'M', head: Buffer.from('<x/>') },
  });
  assert.deepEqual(r.violations, []);
  assert.match(r.notes.join(), /existing reviewer/);
});

test('any file outside the list is rejected', () => {
  for (const path of ['tools/generate.mjs', 'admin/AGENTS.md', 'contribute/AGENTS.md', '.github/CODEOWNERS', 'site/assets/js/app.js', 'site/_headers', 'site/sf.jsonc', 'spacefast.config.ts', 'package.json', 'data/glossary.json', 'site/index.html', 'site/schema/cve.schema.json', 'data/cves/notes.txt', 'site/assets/reviewers/alice.png']) {
    const r = scope(firstContribution({ [path]: { head: Buffer.from('x') } }));
    assert.ok(r.violations.some((v) => v.startsWith(`${path}:`)), `${path} should be rejected`);
  }
});

test('symlinks, executables, submodules, deletions and type changes are rejected', () => {
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0001.json': { mode: '120000', head: Buffer.from('/etc/passwd') } })).violations.join(), /symbolic link/);
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0001.json': { mode: '100755', head: J(draft()) } })).violations.join(), /executable/);
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'D' } }).violations.join(), /delete/);
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'T', head: J(PUBLISHED) } }).violations.join(), /unexpected change type/);
});

test('records: drafts only, status untouched, history only appended, never as an admin or the AI', () => {
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0001.json': { head: J(draft(undefined, undefined, { status: 'published' })) } })).violations.join(), /must have status "draft"/);
  const pub = { ...PUBLISHED, status: 'retracted', history: [...PUBLISHED.history, { by: 'bob', action: 'updated' }] };
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(pub) } }).violations.join(), /only admins change a record's status/);
  const rewritten = { ...PUBLISHED, history: [{ by: 'bob', action: 'drafted' }, { by: 'bob', action: 'updated' }] };
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(rewritten) } }).violations.join(), /changes or removes existing history/);
  const publishedEntry = { ...PUBLISHED, history: [...PUBLISHED.history, { by: 'bob', action: 'published' }] };
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(publishedEntry) } }).violations.join(), /"published" history entry/);
  for (const by of ['admin-amy', 'claude']) {
    const forged = { ...PUBLISHED, title: 'x', history: [...PUBLISHED.history, { by, action: 'updated' }] };
    assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(forged) } }).violations.join(), new RegExp(`as "${by}"`));
  }
  const noEntry = { ...PUBLISHED, title: 'sneaky' };
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(noEntry) } }).violations.join(), /without a new history entry/);
  const stranger = { ...PUBLISHED, history: [...PUBLISHED.history, { by: 'mallory', action: 'updated' }] };
  assert.match(scope({ 'data/cves/CVE-2099-0002.json': { status: 'M', head: J(stranger) } }).violations.join(), /isn't a registered reviewer/);
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0001.json': { head: J({ ...draft(), id: 'CVE-2099-0009' }) } })).violations.join(), /its "id"/);
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0001.json': { head: Buffer.from('not json') } })).violations.join(), /not a JSON object/);
});

test('one record per contribution, one author, generated files only for that record', () => {
  assert.match(scope(firstContribution({ 'data/cves/CVE-2099-0003.json': { head: J(draft('CVE-2099-0003')) } })).violations.join(), /at most 1/);
  assert.match(scope(firstContribution({ 'site/cve/CVE-2099-0002/index.html': { status: 'M', head: Buffer.from('<p>') } })).violations.join(), /doesn't change/);
});

test('reviewers: existing entries untouched, one new human, avatar only for them and a real small JPEG', () => {
  const changed = BASE_REVIEWERS.map((r) => (r.id === 'admin-amy' ? { ...r, displayName: 'Hacked' } : r));
  assert.match(scope(firstContribution({ 'data/reviewers.json': { status: 'M', head: J([...changed, NEW_ME]) } })).violations.join(), /changes or reorders existing reviewers/);
  assert.match(scope(firstContribution({ 'data/reviewers.json': { status: 'M', head: J([...BASE_REVIEWERS, NEW_ME, { id: 'eve', kind: 'human', avatar: null }]) } })).violations.join(), /at most 1/);
  assert.match(scope(firstContribution({ 'data/reviewers.json': { status: 'M', head: J([...BASE_REVIEWERS, { ...NEW_ME, kind: 'ai' }]) } })).violations.join(), /kind "human"/);
  assert.match(scope(firstContribution({ 'data/reviewers.json': { status: 'M', head: J([...BASE_REVIEWERS, { ...NEW_ME, avatar: '../../x.svg' }]) } })).violations.join(), /avatar path/);
  assert.match(scope(firstContribution({ 'site/assets/reviewers/bob.jpg': { status: 'M', head: JPEG } })).violations.join(), /reviewer added in the same contribution/);
  assert.match(scope(firstContribution({ 'site/assets/reviewers/alice.jpg': { head: Buffer.from('<svg/>') } })).violations.join(), /not a JPEG/);
  assert.match(scope(firstContribution({ 'site/assets/reviewers/alice.jpg': { head: Buffer.concat([JPEG, Buffer.alloc(200 * 1024)]) } })).violations.join(), /over the/);
  const adminName = [...BASE_REVIEWERS, { ...NEW_ME, id: 'admin-amy2' }];
  assert.match(scope(firstContribution({ 'data/reviewers.json': { status: 'M', head: J(adminName) } }), { adminIds: ['admin-amy2'] }).violations.join(), /already taken or reserved/);
});

test('parseRawDiff and the rejection comment', () => {
  const raw = ':100644 100644 aaa bbb M\0data/reviewers.json\0:000000 120000 000 ccc A\0data/cves/x.json\0';
  assert.deepEqual(parseRawDiff(raw), [
    { status: 'M', oldMode: '100644', newMode: '100644', path: 'data/reviewers.json' },
    { status: 'A', oldMode: '000000', newMode: '120000', path: 'data/cves/x.json' },
  ]);
  const c = rejectionComment(['tools/x.mjs: not a file contributions may change']);
  assert.match(c, /closed automatically/);
  assert.match(c, /contribute\/AGENTS\.md/);
  assert.ok(allowedLabels().length >= 5);
});

test('git plumbing: commit and worktree changes see symlinks and untracked files, without following them', () => {
  const dir = mkdtempSync(join(tmpdir(), 'itf-scope-'));
  const g = (...a) => {
    const r = spawnSync('git', a, { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  try {
    g('init', '-q', '-b', 'main');
    g('config', 'user.email', 'test@example.invalid');
    g('config', 'user.name', 'Test');
    mkdirSync(join(dir, 'data', 'cves'), { recursive: true });
    writeFileSync(join(dir, 'data', 'reviewers.json'), '[]\n');
    g('add', '-A');
    g('commit', '-q', '-m', 'base');
    const base = g('rev-parse', 'HEAD');
    writeFileSync(join(dir, 'data', 'cves', 'CVE-2099-0001.json'), '{}\n');
    symlinkSync('/etc/hosts', join(dir, 'data', 'cves', 'CVE-2099-0002.json'));
    g('add', '-A');
    g('commit', '-q', '-m', 'head');
    const head = g('rev-parse', 'HEAD');
    const committed = commitChanges(dir, base, head);
    assert.deepEqual(committed.map((c) => [c.status, c.newMode, c.path]), [['A', '100644', 'data/cves/CVE-2099-0001.json'], ['A', '120000', 'data/cves/CVE-2099-0002.json']]);
    assert.equal(commitReader(dir, head)('data/cves/CVE-2099-0002.json').toString(), '/etc/hosts');
    writeFileSync(join(dir, 'tools.mjs'), 'x');
    const wt = worktreeChanges(dir, base);
    assert.deepEqual(wt.map((c) => [c.status, c.newMode, c.path]).sort(), [['A', '100644', 'data/cves/CVE-2099-0001.json'], ['A', '100644', 'tools.mjs'], ['A', '120000', 'data/cves/CVE-2099-0002.json']].sort());
    assert.equal(worktreeReader(dir)('data/cves/CVE-2099-0002.json'), null, 'symlinks are never followed');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pr-check end to end: closes an out-of-scope pull request, passes an in-scope one, refuses off main', async () => {
  const { chmodSync, readFileSync, existsSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const ITF = fileURLToPath(new URL('../itf.mjs', import.meta.url));
  const tmp = mkdtempSync(join(tmpdir(), 'itf-prcheck-'));
  const origin = join(tmp, 'origin.git');
  const work = join(tmp, 'work');
  const stub = join(tmp, 'stub');
  const g = (cwd, ...a) => {
    const r = spawnSync('git', a, { cwd, encoding: 'utf8' });
    assert.equal(r.status, 0, `git ${a.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  try {
    mkdirSync(stub);
    // A stand-in for gh: pr view answers from pr.json, api says "read", every call is logged.
    writeFileSync(join(stub, 'gh'), `#!/usr/bin/env node
const fs = require('fs'); const d = process.env.GH_STUB_DIR; const a = process.argv.slice(2);
fs.appendFileSync(d + '/calls.log', JSON.stringify(a) + '\\n');
if (a[0] === 'pr' && a[1] === 'view') process.stdout.write(fs.readFileSync(d + '/pr.json'));
else if (a[0] === 'api') process.stdout.write('read\\n');
`);
    chmodSync(join(stub, 'gh'), 0o755);
    g(tmp, 'init', '-q', '--bare', '-b', 'main', origin);
    g(tmp, 'clone', '-q', origin, work);
    g(work, 'config', 'user.email', 'test@example.invalid');
    g(work, 'config', 'user.name', 'Test');
    for (const [p, v] of Object.entries({ 'PLAN.md': '#\n', 'schema/validate.mjs': '\n', 'site/index.html': '<p>\n', 'admin/AGENTS.md': '#\n', 'data/reviewers.json': JSON.stringify([{ id: 'bob', kind: 'human', avatar: null }]) + '\n', '.gitignore': '.work/\n' })) {
      mkdirSync(join(work, p, '..'), { recursive: true });
      writeFileSync(join(work, p), v);
    }
    g(work, 'add', '-A');
    g(work, 'commit', '-q', '-m', 'base');
    g(work, 'push', '-q', 'origin', 'main');

    const openPr = (files) => {
      g(work, 'switch', '-q', '-c', `pr-${Object.keys(files).length}-${Date.now()}`, 'main');
      for (const [p, v] of Object.entries(files)) {
        mkdirSync(join(work, p, '..'), { recursive: true });
        writeFileSync(join(work, p), v);
      }
      g(work, 'add', '-A');
      g(work, 'commit', '-q', '-m', 'pr');
      const sha = g(work, 'rev-parse', 'HEAD');
      g(work, 'push', '-q', '-f', 'origin', 'HEAD:refs/pull/7/head');
      g(work, 'switch', '-q', 'main');
      writeFileSync(join(stub, 'pr.json'), JSON.stringify({ number: 7, state: 'OPEN', baseRefName: 'main', headRefOid: sha, author: { login: 'mallory' }, title: 't', url: 'u', isCrossRepository: true, maintainerCanModify: true }));
      writeFileSync(join(stub, 'calls.log'), '');
      return sha;
    };
    const itf = (cwd, ...a) => spawnSync(process.execPath, [ITF, ...a], { cwd, encoding: 'utf8', env: { ...process.env, PATH: `${stub}:${process.env.PATH}`, GH_STUB_DIR: stub, ISTHISFINE_CONFIG_DIR: join(tmp, 'conf'), ISTHISFINE_OFFLINE: '1' } });
    const calls = () => readFileSync(join(stub, 'calls.log'), 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const draft = JSON.stringify({ id: 'CVE-2099-0001', status: 'draft', history: [{ by: 'bob', action: 'drafted' }] });

    // Out of scope: a record plus a tool change. Closed, with the comment.
    openPr({ 'data/cves/CVE-2099-0001.json': draft, 'tools/evil.mjs': 'x' });
    let r = itf(join(work, 'admin'), 'pr-check', '7', '--reject');
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /REJECT[\s\S]*tools\/evil\.mjs/);
    const close = calls().find((c) => c[0] === 'pr' && c[1] === 'close');
    assert.ok(close, 'gh pr close was called');
    assert.match(close[close.indexOf('--comment') + 1], /closed automatically[\s\S]*tools\/evil\.mjs/);
    assert.ok(!existsSync(join(work, 'tools', 'evil.mjs')), 'the pull request is never checked out');

    // In scope: just the draft. Passes, nothing closed.
    const sha = openPr({ 'data/cves/CVE-2099-0001.json': draft });
    r = itf(join(work, 'admin'), 'pr-check', '7', '--reject');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, new RegExp(`PASS[\\s\\S]*${sha}`));
    assert.ok(!calls().some((c) => c[1] === 'close'));

    // Refuses to run from contribute/ (not admin/) or off main, so a pull request can't change the checker.
    assert.equal(itf(work, 'pr-check', '7').status, 64);
    g(work, 'switch', '-q', '-c', 'elsewhere');
    r = itf(join(work, 'admin'), 'pr-check', '7');
    assert.equal(r.status, 64);
    assert.match(r.stderr, /on main/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
