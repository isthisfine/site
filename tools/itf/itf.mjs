#!/usr/bin/env node
// itf: the isthisfine CVE helper. contribute/AGENTS.md (contributors) and admin/AGENTS.md (admins)
// say when to use each command. Network calls are read-only GETs to NVD, CISA KEV, FIRST EPSS and
// Gravatar. This script never runs the Spacefast CLI. `scope` and `pr-check` run read-only git (fetch,
// diff, cat-file) and gh; `pr-check --reject` closes a pull request that fails the check.
//
//   node tools/itf/itf.mjs <command> [args] [--json] [--root PATH]
//   The repo is --root (alias --repo) or the nearest clone at or above the current directory,
//   never the clone this script lives in. Work files go to <repo>/contribute/.work/, or to
//   <repo>/admin/.work/ when run from inside admin/.
//
// Commands
//   whoami                         you, from ~/.config/isthisfine/identity.json
//   preflight                      registered, git branch and clean tree, npm run check
//   browse [--days 7] [--kev-days 30] [--keyword K] [--page N] [--refresh]
//   fetch <CVE-ID>                 official facts, KEV status, eligibility (score ≥ 7.5)
//   scaffold <CVE-ID>              start a work file for a new CVE (official facts pre-filled)
//   edit <CVE-ID>                  start a work file from an existing record
//   todos <work-file>              list placeholders still to fill, then validate
//   validate <work-file|CVE-ID>    run the site's validator on one record
//   save <work-file> --summary S [--ai] [--fix-links-confirmed]
//                                  write data/cves/<ID>.json + a drafted/updated entry
//   review <CVE-ID> --summary S              append "reviewed" (checked, no changes)
//   publish <CVE-ID> --summary S             status published + "published" entry (admin/ only)
//   retract <CVE-ID> --summary S             status retracted + "retracted" entry (admin/ only)
//   kev-refresh <CVE-ID>                     re-check CISA KEV and update `kev`
//   list                           site CVEs, drafts and stale first
//   gravatar <URL>                 look up a Gravatar profile (name + avatar) to confirm
//   register [--linkedin URL] [--gravatar URL] [--name NAME]
//   set-name <NAME>                change your saved display name (LinkedIn-only reviewers)
//   refresh-reviewers              re-fetch every Gravatar name and avatar; writes only changes (admin/ only)
//   scope                          check this branch (and uncommitted files) against the files a
//                                  contribution may change; anything else gets a pull request closed
//   pr-check <N> [--reject]        check pull request N the same way, from an up-to-date main
//                                  (admin/ only); --reject closes it, with a comment, if it fails

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { browse } from './lib/browse.mjs';
import { fetchKevCatalog, kevBlock } from './lib/kev.mjs';
import { eligibility, fetchCve, fetchSourceName, normalizeCve } from './lib/nvd.mjs';
import { appendHistory, changedFields, makeEntry, secondReviewerProblem, stamp } from './lib/history.mjs';
import { orderKeys, scaffold, todos } from './lib/record.mjs';
import { changeLinks } from './lib/exploit.mjs';
import { lookupGravatar, refreshReviewers, registerReviewer } from './lib/reviewers.mjs';
import { DEFAULT_LIMITS, allowedLabels, checkScope, rejectionComment } from './lib/scope.mjs';
import { commitChanges, commitReader, gh, git, run, tryGit, worktreeChanges, worktreeReader } from './lib/git.mjs';
import { IDENTITY_FILE, importRepo, itfConfig, listRecords, paths, readIdentity, readJson, repoRoot, validateRecord, workDir, workflowOf, writeIdentity, writeJson } from './lib/repo.mjs';

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function parseArgs(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=', 2);
      if (v !== undefined) out.flags[k] = v;
      else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) out.flags[k] = argv[++i];
      else out.flags[k] = true;
    } else out._.push(a);
  }
  return out;
}

class UsageError extends Error {}

function needId(id) {
  const v = String(id ?? '').trim().toUpperCase();
  if (!CVE_RE.test(v)) throw new UsageError(`Expected a CVE id like CVE-2024-6387, got "${id ?? ''}".`);
  return v;
}

function needIdentity() {
  const a = readIdentity();
  if (!a?.reviewerId) throw new UsageError(`You're not registered yet (${IDENTITY_FILE} is missing). Run "register" first.`);
  return a;
}

/** publish, retract and refresh-reviewers are admin steps, run from admin/ (admin/AGENTS.md). */
function needAdminWorkflow(root, cmd) {
  if (workflowOf(root) !== 'admin') {
    throw new UsageError(`"${cmd}" is an admin step, run from the repo's admin/ folder. Contributors leave records as drafts; an admin publishes them while reviewing the pull request (contribute/AGENTS.md).`);
  }
}

function needSummary(flags) {
  if (!flags.summary || flags.summary === true) throw new UsageError('Pass --summary "one line saying what you did".');
  return String(flags.summary);
}

const print = (json, obj, human) => (json ? console.log(JSON.stringify(obj, null, 2)) : human());

function loadWork(file) {
  const raw = readJson(resolve(file));
  return raw.record ? raw : { record: raw, suggestions: {}, thin: [] };
}

async function writeValidated(root, record) {
  const v = await validateRecord(root, record);
  if (v.errors.length) return v;
  writeJson(paths(root).cveFile(record.id), orderKeys(record));
  return v;
}

function reportValidation(v) {
  for (const w of v.warnings) console.log(`  warning: ${w}`);
  for (const e of v.errors) console.log(`  error: ${e}`);
}

async function statusChange(root, id, { action, status, summary, extra }) {
  const admin = needIdentity();
  const file = paths(root).cveFile(id);
  if (!existsSync(file)) throw new UsageError(`${id} is not in data/cves/.`);
  let rec = readJson(file);
  if (extra) {
    const problem = extra(rec, admin);
    if (problem) throw new UsageError(problem);
  }
  if (status) rec = { ...rec, status };
  rec = appendHistory(rec, makeEntry({ by: admin.reviewerId, action, summary, fields: status ? ['status'] : [] }));
  const v = await writeValidated(root, rec);
  if (v.errors.length) {
    console.log(`Not saved: ${id} fails validation.`);
    reportValidation(v);
    return 1;
  }
  console.log(`${id}: ${action}${status ? `, status is now ${status}` : ''}. Next: npm run generate, then review the diff.`);
  return 0;
}

export async function main(argv = process.argv.slice(2)) {
  const { _: [cmd, ...rest], flags } = parseArgs(argv);
  const json = Boolean(flags.json);
  if (!cmd || cmd === 'help' || flags.help) {
    console.log(readUsage());
    return 0;
  }
  const explicitRoot = [flags.root, flags.repo].find((v) => typeof v === 'string');
  const root = cmd === 'gravatar' ? null : repoRoot(explicitRoot);
  const p = root ? paths(root) : null;

  switch (cmd) {
    case 'whoami': {
      const a = readIdentity();
      if (!a) {
        print(json, { registered: false }, () => console.log(`Not registered yet (${IDENTITY_FILE} is missing). Run "register".`));
        return 0;
      }
      const reviewers = existsSync(p.reviewers) ? readJson(p.reviewers) : [];
      const me = reviewers.find((r) => r.id === a.reviewerId) ?? null;
      print(json, { ...a, reviewer: me }, () => {
        console.log(`You: ${me?.displayName ?? '(missing from data/reviewers.json!)'} [${a.reviewerId}]`);
        if (me) console.log(`  LinkedIn: ${me.linkedinUrl ?? 'none'} · Gravatar: ${me.gravatarUrl ?? 'none'} · avatar: ${me.avatar ?? 'initials'}`);
        console.log(`  repo: ${a.repoPath}`);
      });
      return me ? 0 : 1;
    }

    case 'preflight': {
      const problems = [];
      const workflow = workflowOf(root);
      if (!readIdentity()) problems.push(`Not registered (${IDENTITY_FILE} is missing): run "register" first.`);
      const branch = spawnSync('git', ['branch', '--show-current'], { cwd: root, encoding: 'utf8' }).stdout?.trim() || null;
      const git = spawnSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' });
      if (git.status !== 0) problems.push('git status failed: is this a git clone?');
      else if (git.stdout.trim()) problems.push(`The git tree is not clean:\n${git.stdout.trimEnd()}`);
      const check = spawnSync('npm', ['run', '--silent', 'check'], { cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
      if (check.status !== 0) problems.push(`npm run check fails:\n${(check.stdout + check.stderr).trim().split('\n').slice(-25).join('\n')}`);
      const notes = workflow === 'contribute' && branch === 'main' ? ['You are on main. Before saving a record, start a branch: git switch -c cve/<CVE-ID>'] : [];
      print(json, { ok: !problems.length, workflow, branch, problems, notes }, () => {
        if (!problems.length) console.log(`Preflight ok (${workflow} workflow, branch ${branch ?? 'unknown'}): registered, git tree clean, npm run check passes.`);
        else for (const x of problems) console.log(`- ${x}`);
        for (const n of notes) console.log(`note: ${n}`);
      });
      return problems.length ? 1 : 0;
    }

    case 'browse': {
      const onSite = new Set(listRecords(root).map((r) => r.id));
      const res = await browse({
        days: Number(flags.days ?? 7),
        kevDays: Number(flags['kev-days'] ?? 30),
        keyword: typeof flags.keyword === 'string' ? flags.keyword : null,
        page: Number(flags.page ?? 1),
        refresh: Boolean(flags.refresh),
        onSite,
      });
      print(json, res, () => {
        console.log(`Recent severe CVEs not on the site: ${res.total} (page ${res.page} of ${res.pages}). KEV first, then EPSS percentile.`);
        for (const [i, r] of res.rows.entries()) {
          console.log(`${String((res.page - 1) * 20 + i + 1).padStart(3)}. ${r.id}  ${r.score.toFixed(1)} (${r.scoreFrom} v${r.cvss})${r.kev ? '  KEV' : ''}  ${r.vendorProduct}`);
          console.log(`     ${r.blurb}`);
        }
        if (res.page < res.pages) console.log(`More: browse --page ${res.page + 1}${flags.keyword ? ` --keyword ${flags.keyword}` : ''}`);
      });
      return 0;
    }

    case 'fetch': {
      const id = needId(rest[0]);
      const onSite = existsSync(p.cveFile(id));
      const norm = normalizeCve(await fetchCve(id));
      const elig = eligibility(norm);
      const catalog = await fetchKevCatalog();
      const kev = kevBlock(catalog, id);
      const cnaName = norm?.score?.source === 'cna' ? await fetchSourceName(norm.score.sourceIdentifier) : null;
      const { sourceIdentifier, ...score } = norm?.score ?? {};
      const out = { id, onSite, eligible: elig.eligible, reason: elig.reason, kev, official: norm && { ...norm, score: norm.score ? { ...score, sourceName: norm.score.source === 'nvd' ? 'NVD' : cnaName } : null } };
      print(json, out, () => {
        if (onSite) console.log(`${id} is already on the site: use the update path (edit ${id}).`);
        if (!norm) return console.log(`${id}: NVD has no record.`);
        console.log(`${id} · NVD status ${norm.vulnStatus} · published ${norm.publishedAt}`);
        console.log(`  Official score: ${norm.score ? `${norm.score.baseScore} CVSS ${norm.score.version} from ${norm.score.source === 'nvd' ? 'NVD' : cnaName ?? 'the CNA'} (${score.vector})` : 'none'}`);
        console.log(`  CWE: ${norm.cwe.join(', ') || 'none'} · KEV: ${kev.listed ? `listed ${kev.dateAdded}` : 'not listed'} (checked ${kev.checkedAt})`);
        console.log(`  ${norm.description}`);
        console.log(elig.eligible ? '  Eligible: official score ≥ 7.5.' : `  Not eligible: ${elig.reason}`);
      });
      return elig.eligible ? 0 : 2;
    }

    case 'scaffold': {
      const id = needId(rest[0]);
      if (existsSync(p.cveFile(id))) {
        console.log(`${id} is already on the site. Use "edit ${id}" (update path).`);
        return 3;
      }
      const norm = normalizeCve(await fetchCve(id));
      const elig = eligibility(norm);
      if (!elig.eligible) {
        console.log(`Refusing ${id}: ${elig.reason}`);
        return 2;
      }
      const kev = kevBlock(await fetchKevCatalog(), id);
      const cnaName = norm.score.source === 'cna' ? await fetchSourceName(norm.score.sourceIdentifier) : null;
      const work = scaffold(norm, { kev, cnaName });
      const WORK_DIR = workDir(root);
      const file = join(WORK_DIR, `${id}.json`);
      if (existsSync(file) && !flags.force) {
        console.log(`A work file already exists: ${file}. Keep editing it, or pass --force to start over.`);
        return 3;
      }
      mkdirSync(WORK_DIR, { recursive: true });
      writeJson(file, work);
      print(json, { file, ...work }, () => {
        console.log(`Work file: ${file}`);
        console.log(`Pre-filled from NVD/CISA (confirm each with the user): score ${norm.score.baseScore} (${norm.score.version}, ${work.record.official.cvss.sourceName}), vector ${norm.score.vector}, CWE ${norm.cwe.join(', ') || 'none'}, published ${norm.publishedAt}, KEV ${kev.listed ? `listed ${kev.dateAdded}` : 'not listed'}.`);
        console.log(`Suggested: ${work.suggestions.references.length} reference(s), ${work.suggestions.affected.length} affected-product hint(s).`);
        if (work.thin.length) console.log(`Thin spots to raise with the user:\n${work.thin.map((t) => `  - ${t}`).join('\n')}`);
      });
      return 0;
    }

    case 'edit': {
      const id = needId(rest[0]);
      if (!existsSync(p.cveFile(id))) throw new UsageError(`${id} is not in data/cves/. Use "scaffold ${id}" for a new CVE.`);
      const WORK_DIR = workDir(root);
      const file = join(WORK_DIR, `${id}.json`);
      if (existsSync(file) && !flags.force) {
        console.log(`A work file already exists: ${file}. Keep editing it, or pass --force to start over.`);
        return 3;
      }
      mkdirSync(WORK_DIR, { recursive: true });
      writeJson(file, { record: readJson(p.cveFile(id)), suggestions: {}, thin: [] });
      console.log(`Work file: ${file} (history is kept from data/ on save; edits to it are ignored).`);
      return 0;
    }

    case 'todos':
    case 'validate': {
      const arg = rest[0];
      if (!arg) throw new UsageError(`Usage: ${cmd} <work-file${cmd === 'validate' ? '|CVE-ID' : ''}>`);
      const record = CVE_RE.test(arg) ? readJson(p.cveFile(arg)) : loadWork(arg).record;
      const left = todos(record);
      const v = await validateRecord(root, { ...record, history: record.history?.length ? record.history : [makeEntry({ by: readIdentity()?.reviewerId ?? 'claude', action: 'drafted', summary: 'validation preview' })] });
      const confirm = changeLinks(record.references);
      print(json, { todos: left, confirmFixLinks: confirm.map((r) => r.url), ...v }, () => {
        if (left.length) console.log(`Still TODO (${left.length}):\n${left.map((t) => `  ${t}`).join('\n')}`);
        if (confirm.length) console.log(`Ask the user to confirm each of these is a fix or a revert, not the change that introduced the flaw:\n${confirm.map((r) => `  [${r.id}] ${r.url}`).join('\n')}`);
        if (!v.errors.length) console.log(`Valid${left.length ? ' apart from the TODOs' : ''}.`);
        reportValidation(v);
      });
      return v.errors.length || left.length ? 1 : 0;
    }

    case 'save': {
      const admin = needIdentity();
      const summary = needSummary(flags);
      if (!rest[0]) throw new UsageError('Usage: save <work-file> --summary S [--ai] [--fix-links-confirmed]');
      const { record: candidate } = loadWork(rest[0]);
      const id = needId(candidate.id);
      const left = todos(candidate);
      if (left.length) {
        console.log(`Not saved: ${left.length} placeholder(s) left:\n${left.map((t) => `  ${t}`).join('\n')}`);
        return 1;
      }
      const file = p.cveFile(id);
      const existing = existsSync(file) ? readJson(file) : null;
      // PLAN.md §14: a commit/PR/MR link may be the change that introduced the flaw. New ones need the user's OK.
      const known = new Set((existing?.references ?? []).map((r) => r.url));
      const unconfirmed = changeLinks(candidate.references).filter((r) => !known.has(r.url));
      if (unconfirmed.length && !flags['fix-links-confirmed']) {
        console.log(`Not saved: confirm with the user that each of these is a fix or a revert, not the change that introduced the flaw, then rerun with --fix-links-confirmed:\n${unconfirmed.map((r) => `  [${r.id}] ${r.url}`).join('\n')}`);
        return 1;
      }
      const base = Object.fromEntries(Object.entries(candidate).filter(([k]) => !k.startsWith('_') && k !== 'review'));
      let rec = { ...base, status: existing?.status ?? 'draft', history: existing?.history ?? [] };
      if (rec.agentPrompt) rec.agentPrompt = { lookFor: rec.agentPrompt.lookFor };
      const fields = existing ? changedFields(existing, rec) : ['*'];
      if (existing && !fields.length) {
        console.log(`No changes to ${id}. To record a check with no changes, use "review ${id}".`);
        return 0;
      }
      rec = appendHistory(rec, makeEntry({ by: admin.reviewerId, action: existing ? 'updated' : 'drafted', summary, fields, aiSuggested: Boolean(flags.ai) }));
      const v = await writeValidated(root, rec);
      if (v.errors.length) {
        console.log(`Not saved: ${id} fails validation.`);
        reportValidation(v);
        return 1;
      }
      reportValidation(v);
      console.log(`Saved data/cves/${id}.json (${existing ? `updated: ${fields.join(', ')}` : 'new draft'}). Next: npm run generate.`);
      return 0;
    }

    case 'review':
      return statusChange(root, needId(rest[0]), { action: 'reviewed', summary: needSummary(flags) });

    case 'publish': {
      needAdminWorkflow(root, 'publish');
      const cfg = itfConfig();
      return statusChange(root, needId(rest[0]), {
        action: 'published',
        status: 'published',
        summary: needSummary(flags),
        extra: (rec, admin) => {
          if (rec.status === 'published') return `${rec.id} is already published. Use "review" or "save" instead.`;
          return cfg.requireSecondReviewer ? secondReviewerProblem(rec, admin.reviewerId, readJson(p.reviewers)) : null;
        },
      });
    }

    case 'retract':
      needAdminWorkflow(root, 'retract');
      return statusChange(root, needId(rest[0]), {
        action: 'retracted',
        status: 'retracted',
        summary: needSummary(flags),
        extra: (rec) => (rec.status === 'retracted' ? `${rec.id} is already retracted.` : null),
      });

    case 'kev-refresh': {
      const admin = needIdentity();
      const id = needId(rest[0]);
      const file = p.cveFile(id);
      if (!existsSync(file)) throw new UsageError(`${id} is not in data/cves/.`);
      const rec = readJson(file);
      const kev = kevBlock(await fetchKevCatalog(), id);
      const next = { ...rec, kev };
      const listedChanged = kev.listed !== rec.kev.listed || kev.dateAdded !== rec.kev.dateAdded;
      const summary = listedChanged ? `CISA KEV now ${kev.listed ? `lists it (added ${kev.dateAdded})` : 'does not list it'}.` : `Re-checked CISA KEV: ${kev.listed ? 'still listed' : 'still not listed'}.`;
      const out = appendHistory(next, makeEntry({ by: admin.reviewerId, action: 'updated', summary, fields: changedFields(rec, next) }));
      const v = await writeValidated(root, out);
      if (v.errors.length) {
        console.log(`Not saved: ${summary} The record no longer validates; most likely exploitMaturity must change. Update it with "edit ${id}" and "save".`);
        reportValidation(v);
        return 1;
      }
      console.log(`${id}: ${summary}`);
      return 0;
    }

    case 'list': {
      const { deriveReview, isStale } = await importRepo(root, 'schema/derive.mjs');
      const reviewers = existsSync(p.reviewers) ? readJson(p.reviewers) : [];
      const now = new Date();
      const rows = listRecords(root).map((r) => {
        const rv = deriveReview(r, reviewers);
        const days = rv.lastReviewedAt ? Math.floor((now - Date.parse(rv.lastReviewedAt)) / 86_400_000) : null;
        return { id: r.id, tradeName: r.tradeName ?? null, status: r.status, stale: r.status !== 'retracted' && isStale(rv, now), lastReviewedDaysAgo: days, lastUpdatedAt: rv.lastUpdatedAt, title: r.title };
      });
      const rank = (r) => (r.status === 'draft' ? 0 : r.stale ? 1 : r.status === 'published' ? 2 : 3);
      rows.sort((a, b) => rank(a) - rank(b) || (a.lastUpdatedAt < b.lastUpdatedAt ? 1 : -1));
      print(json, rows, () => {
        if (!rows.length) console.log('No CVEs in data/cves/ yet.');
        for (const r of rows) {
          const tag = r.status === 'draft' ? 'DRAFT' : r.stale ? 'STALE' : r.status.toUpperCase();
          console.log(`${tag.padEnd(9)} ${r.id}${r.tradeName ? ` (${r.tradeName})` : ''}  last reviewed ${r.lastReviewedDaysAgo === null ? 'never by a human' : `${r.lastReviewedDaysAgo} days ago`}  ${r.title}`);
        }
      });
      return 0;
    }

    case 'gravatar': {
      const prof = await lookupGravatar(rest[0]);
      print(json, prof, () => console.log(prof ? `Gravatar profile: name "${prof.displayName ?? '(none)'}", avatar ${prof.avatarUrl ? 'yes' : 'none'}` : 'No public Gravatar profile at that URL.'));
      return prof ? 0 : 1;
    }

    case 'register': {
      if (readIdentity() && !flags.force) {
        console.log(`Already registered (${IDENTITY_FILE}). Pass --force to register a new reviewer id.`);
        return 3;
      }
      const { reviewer, warnings } = await registerReviewer(root, {
        displayName: typeof flags.name === 'string' ? flags.name : undefined,
        linkedinUrl: typeof flags.linkedin === 'string' ? flags.linkedin : undefined,
        gravatarUrl: typeof flags.gravatar === 'string' ? flags.gravatar : undefined,
      });
      writeIdentity({ reviewerId: reviewer.id, repoPath: root });
      for (const w of warnings) console.log(`warning: ${w}`);
      print(json, reviewer, () => console.log(`Registered ${reviewer.displayName} as "${reviewer.id}". Saved ${IDENTITY_FILE} and data/reviewers.json${reviewer.avatar ? ` and site/${reviewer.avatar}` : ''}.`));
      return 0;
    }

    case 'set-name': {
      const admin = needIdentity();
      const name = rest.join(' ').trim();
      if (!name || name.length > 80) throw new UsageError('Usage: set-name <display name, at most 80 characters>');
      const list = readJson(p.reviewers);
      const me = list.find((r) => r.id === admin.reviewerId);
      if (!me) throw new UsageError(`${admin.reviewerId} is missing from data/reviewers.json.`);
      if (me.gravatarUrl) throw new UsageError('Your name comes from Gravatar; change it there, then run refresh-reviewers.');
      if (me.displayName === name) {
        console.log('Name unchanged.');
        return 0;
      }
      writeJson(p.reviewers, list.map((r) => (r.id === me.id ? { ...r, displayName: name, refreshedAt: stamp() } : r)));
      console.log(`Display name is now "${name}".`);
      return 0;
    }

    case 'refresh-reviewers': {
      needAdminWorkflow(root, 'refresh-reviewers');
      const res = await refreshReviewers(root);
      print(json, res, () => {
        console.log(res.changed.length ? `Updated: ${res.changed.join(', ')}` : 'No reviewer profile changed.');
        for (const w of res.warnings) console.log(`warning: ${w}`);
      });
      return 0;
    }

    case 'scope': {
      const cfg = itfConfig();
      const remote = tryGit(root, ['remote', 'get-url', 'upstream']) !== null ? 'upstream' : 'origin';
      const url = tryGit(root, ['remote', 'get-url', remote]) ?? '';
      const fetched = run('git', ['fetch', '--quiet', remote, 'main'], { cwd: root }).status === 0;
      const mb = tryGit(root, ['merge-base', `${remote}/main`, 'HEAD']);
      if (!mb) throw new UsageError(`Can't find ${remote}/main. Is "${remote}" the isthisfine/site repo?`);
      const res = checkScope({ changes: worktreeChanges(root, mb), readBase: commitReader(root, mb), readHead: worktreeReader(root), adminIds: cfg.adminReviewerIds ?? [], limits: { ...DEFAULT_LIMITS, ...cfg.contributionLimits } });
      const extra = [];
      if (!url.includes(cfg.repo)) extra.push(`"${remote}" is ${url || 'not set'}, not ${cfg.repo}: compared against it anyway.`);
      if (!fetched) extra.push(`Couldn't fetch ${remote}/main; compared against the copy you already have.`);
      print(json, { ok: !res.violations.length, base: `${remote}/main`, ...res, notes: [...res.notes, ...extra], allowed: allowedLabels() }, () => {
        if (!res.violations.length) console.log(`In scope: this branch only changes files a contribution may change (compared with ${remote}/main).`);
        else {
          console.log(`OUT OF SCOPE. A pull request with these changes is closed automatically:\n${res.violations.map((v) => `  - ${v}`).join('\n')}`);
          console.log(`A contribution may change only:\n${allowedLabels().map((l) => `  - ${l}`).join('\n')}`);
        }
        for (const n of [...res.notes, ...extra]) console.log(`note: ${n}`);
      });
      return res.violations.length ? 1 : 0;
    }

    case 'pr-check': {
      needAdminWorkflow(root, 'pr-check');
      const cfg = itfConfig();
      const n = String(rest[0] ?? '');
      if (!/^\d+$/.test(n)) throw new UsageError('Usage: pr-check <pull request number> [--reject]');
      // The check must run from trusted code: an up-to-date main, never the pull request's own checkout.
      if (tryGit(root, ['branch', '--show-current']) !== 'main') throw new UsageError('Run pr-check on main (git switch main), so the pull request can\'t change the check itself.');
      if (git(root, ['status', '--porcelain'])) throw new UsageError('Run pr-check from a clean tree on main.');
      git(root, ['fetch', '--quiet', 'origin', 'main']);
      if (git(root, ['rev-parse', 'HEAD']) !== git(root, ['rev-parse', 'origin/main'])) throw new UsageError('main is not the same as origin/main. Run git pull (or reset to origin/main), then pr-check again.');
      const pr = JSON.parse(gh(['pr', 'view', n, '--repo', cfg.repo, '--json', 'number,state,baseRefName,headRefOid,author,title,url,isCrossRepository,maintainerCanModify']));
      if (pr.state !== 'OPEN') throw new UsageError(`Pull request #${n} is ${pr.state.toLowerCase()}.`);
      git(root, ['fetch', '--quiet', 'origin', `refs/pull/${n}/head`]);
      const sha = git(root, ['rev-parse', 'FETCH_HEAD']);
      if (sha !== pr.headRefOid) throw new UsageError(`Pull request #${n} changed while it was being fetched. Run pr-check again.`);
      const mb = git(root, ['merge-base', 'origin/main', sha]);
      const me = readIdentity()?.reviewerId;
      const res = checkScope({ changes: commitChanges(root, mb, sha), readBase: commitReader(root, mb), readHead: commitReader(root, sha), adminIds: [...(cfg.adminReviewerIds ?? []), ...(me ? [me] : [])], limits: { ...DEFAULT_LIMITS, ...cfg.contributionLimits } });
      if (pr.baseRefName !== 'main') res.violations.unshift(`targets "${pr.baseRefName}", not main`);
      const files = commitChanges(root, mb, sha).map((c) => `${c.status} ${c.path}`);
      let closed = false;
      let skippedClose = null;
      if (res.violations.length && flags.reject) {
        const perm = run('gh', ['api', `repos/${cfg.repo}/collaborators/${pr.author.login}/permission`, '--jq', '.permission']);
        if (perm.status === 0 && ['admin', 'maintain', 'write'].includes(perm.stdout.trim())) skippedClose = `${pr.author.login} has ${perm.stdout.trim()} access, so this isn't an outside contribution: not closed. Review it as a code change.`;
        else {
          gh(['pr', 'close', n, '--repo', cfg.repo, '--comment', rejectionComment(res.violations)]);
          closed = true;
        }
      }
      const out = { pr: { number: pr.number, title: pr.title, url: pr.url, author: pr.author.login, headSha: sha, maintainerCanModify: pr.maintainerCanModify }, ok: !res.violations.length, closed, files, ...res, ...(skippedClose ? { skippedClose } : {}) };
      print(json, out, () => {
        console.log(`#${pr.number} "${pr.title}" by ${pr.author.login}, head ${sha.slice(0, 12)}`);
        console.log(files.map((f) => `  ${f}`).join('\n') || '  (no file changes)');
        if (!res.violations.length) {
          console.log(`PASS: only allowed files, plain files, history appended by ${res.authors.join(', ') || 'nobody'}${res.newReviewers.length ? `, new reviewer ${res.newReviewers.join(', ')}` : ''}.`);
          console.log(`Next: gh pr checkout ${n} --repo ${cfg.repo}, then confirm git rev-parse HEAD is ${sha}. Merge later with --match-head-commit.`);
          if (!pr.maintainerCanModify) console.log('note: "Allow edits by maintainers" is off, so the publish commit can\'t go on this pull request.');
        } else {
          console.log(`REJECT:\n${res.violations.map((v) => `  - ${v}`).join('\n')}`);
          if (closed) console.log(`Closed #${n} with a comment listing these.`);
          else if (skippedClose) console.log(skippedClose);
          else console.log('Not closed (run with --reject to close it).');
        }
        for (const x of res.notes) console.log(`note: ${x}`);
      });
      return res.violations.length ? 1 : 0;
    }

    default:
      throw new UsageError(`Unknown command "${cmd}". Run with --help.`);
  }
}

function readUsage() {
  const src = readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n');
  return src.slice(1).filter((l, i, a) => l.startsWith('//') && a.slice(0, i).every((x) => x.startsWith('//'))).map((l) => l.replace(/^\/\/ ?/, '')).join('\n');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  try {
    process.exitCode = await main();
  } catch (err) {
    console.error(err instanceof UsageError ? err.message : `error: ${err.message}`);
    process.exitCode = err instanceof UsageError ? 64 : 1;
  }
}

