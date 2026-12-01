// Read-only git and gh plumbing for `itf scope` and `itf pr-check`. Nothing here checks out, merges or
// runs code from the branch being checked: it lists changes and reads blobs (no textconv, no external diff).
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseRawDiff } from './scope.mjs';

export function run(cmd, args, { cwd, input, buffer = false } = {}) {
  const r = spawnSync(cmd, args, { cwd, input, encoding: buffer ? 'buffer' : 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new Error(`${cmd} failed to start: ${r.error.message}`);
  return r;
}

export function git(cwd, args, opts = {}) {
  const r = run('git', args, { cwd, ...opts });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${(r.stderr ?? '').toString().trim()}`);
  return opts.buffer ? r.stdout : r.stdout.trim();
}

export const tryGit = (cwd, args) => {
  const r = run('git', args, { cwd });
  return r.status === 0 ? r.stdout.trim() : null;
};

/** A blob reader for a commit: path → Buffer, or null if it isn't there. */
export function commitReader(cwd, rev) {
  return (path) => {
    const r = run('git', ['cat-file', 'blob', `${rev}:${path}`], { cwd, buffer: true });
    return r.status === 0 ? r.stdout : null;
  };
}

/** Changes between two commits (renames split into delete + add). */
export function commitChanges(cwd, from, to) {
  return parseRawDiff(git(cwd, ['diff', '--raw', '-z', '--no-renames', '--no-ext-diff', '--no-textconv', from, to]));
}

/** Changes from a commit to the working tree, including untracked files. */
export function worktreeChanges(cwd, from) {
  const tracked = parseRawDiff(git(cwd, ['diff', '--raw', '-z', '--no-renames', '--no-ext-diff', '--no-textconv', from]));
  const untracked = git(cwd, ['ls-files', '--others', '--exclude-standard', '-z']).split('\0').filter(Boolean);
  const modeOf = (p) => {
    const st = lstatSync(join(cwd, p));
    if (st.isSymbolicLink()) return '120000';
    return st.mode & 0o111 ? '100755' : '100644';
  };
  // For tracked files git reports the index mode for the worktree side; re-read it from disk.
  const fix = (c) => (c.status === 'D' ? c : { ...c, newMode: modeOf(c.path) });
  return [...tracked.map(fix), ...untracked.map((path) => ({ status: 'A', oldMode: '000000', newMode: modeOf(path), path }))];
}

/** A working-tree reader: path → Buffer, or null. Symbolic links are never followed. */
export function worktreeReader(cwd) {
  return (path) => {
    const p = join(cwd, path);
    if (!existsSync(p) || lstatSync(p).isSymbolicLink()) return null;
    return readFileSync(p);
  };
}

export function gh(args, { cwd } = {}) {
  const r = run('gh', args, { cwd });
  if (r.status !== 0) throw new Error(`gh ${args.join(' ')} failed: ${(r.stderr || r.stdout).trim()}`);
  return r.stdout.trim();
}
