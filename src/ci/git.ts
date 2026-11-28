/**
 * Reading two commits out of a repository.
 *
 * Both sides of the comparison are materialised with `git archive`, so the check
 * sees exactly what each commit holds. The alternative — scanning the worktree
 * for one side — would let an uncommitted fix change the verdict of a check about
 * committed code, and would make the two sides disagree about what "the tree"
 * means. Submodules are not included by `git archive`; a scanner cannot read them
 * here, and the coverage section says so rather than implying they were read.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';

export class GitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GitError';
  }
}

/** Archives larger than this are refused rather than loaded into memory. */
const MAX_ARCHIVE_BYTES = 1_024 * 1_024 * 1_024;

function git(repo: string, args: string[], encoding: 'utf8' | 'buffer' = 'utf8'): string | Buffer {
  try {
    return execFileSync('git', ['-C', repo, ...args], {
      encoding,
      maxBuffer: MAX_ARCHIVE_BYTES,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    const stderr = (error as { stderr?: Buffer | string }).stderr;
    const detail = stderr ? String(stderr).trim() : error instanceof Error ? error.message : String(error);
    throw new GitError(`git ${args.join(' ')} failed: ${detail}`);
  }
}

/** A ref git will accept, without letting an argument look like an option. */
function assertRef(ref: string): void {
  if (ref.trim() === '') throw new GitError('a ref is empty');
  if (ref.startsWith('-')) throw new GitError(`"${ref}" starts with a dash, which git would read as an option`);
  if (/[\s\u0000-\u001f]/.test(ref)) throw new GitError(`"${ref}" contains whitespace or a control character`);
}

export function isGitRepository(repo: string): boolean {
  try {
    git(repo, ['rev-parse', '--git-dir']);
    return true;
  } catch {
    return false;
  }
}

/** The commit a ref names, so a moved branch is visible in the report. */
export function resolveCommit(repo: string, ref: string): string {
  assertRef(ref);
  return String(git(repo, ['rev-parse', '--verify', `${ref}^{commit}`])).trim();
}

/** Every path in the commit, repo-relative and sorted. */
export function listFiles(repo: string, commit: string): string[] {
  assertRef(commit);
  const out = String(git(repo, ['ls-tree', '-r', '-z', '--name-only', commit]));
  return out.split('\u0000').filter((path) => path !== '').sort();
}

/**
 * Every path that differs between two commits, including the ones that no longer
 * exist at `to`. The caller filters to what the head tree still holds.
 */
export function changedFiles(repo: string, from: string, to: string): string[] {
  assertRef(from);
  assertRef(to);
  const out = String(git(repo, ['diff', '--name-only', '-z', from, to]));
  return out.split('\u0000').filter((path) => path !== '').sort();
}

/**
 * Every path in the commit with the id of the object it holds, which is the git
 * blob hash of its content. A submodule is recorded as `gitlink:<sha>` rather
 * than as a fixed word: two commits that pin different submodule commits are a
 * change, and an id that dropped the sha would make them look identical.
 *
 * This reads the whole tree without reading a byte of content, which is what
 * makes a commit comparable against a directory whose files had to be hashed.
 */
export function treeEntries(repo: string, commit: string): Map<string, string> {
  assertRef(commit);
  const out = String(git(repo, ['ls-tree', '-r', '-z', commit]));
  const entries = new Map<string, string>();
  for (const record of out.split('\u0000')) {
    if (record === '') continue;
    const tab = record.indexOf('\t');
    if (tab === -1) throw new GitError(`git ls-tree returned a record with no path: ${record}`);
    const [mode, type, object] = record.slice(0, tab).split(' ');
    if (object === undefined) throw new GitError(`git ls-tree returned a record with no object: ${record}`);
    const gitlink = mode === '160000' || type === 'commit';
    entries.set(record.slice(tab + 1), gitlink ? `gitlink:${object}` : object);
  }
  return entries;
}

/** Unpacks the commit's tree into `destination`, which must be empty. */
export function materialise(repo: string, commit: string, destination: string): void {
  assertRef(commit);
  const archive = git(repo, ['archive', '--format=tar', commit], 'buffer') as Buffer;
  if (archive.byteLength === 0) throw new GitError(`git archive produced nothing for ${commit}`);
  if (archive.byteLength > MAX_ARCHIVE_BYTES) {
    throw new GitError(`the tree at ${commit} is larger than ${MAX_ARCHIVE_BYTES} bytes to unpack`);
  }

  mkdirSync(destination, { recursive: true });
  const unpacked = spawnSync('tar', ['-x', '-f', '-', '-C', destination], {
    input: archive,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (unpacked.status !== 0) {
    throw new GitError(
      `tar could not unpack ${commit}: ${String(unpacked.stderr ?? '').trim() || `exit ${unpacked.status}`}`,
    );
  }
}

/**
 * Every file under a directory, as sorted repo-relative paths.
 *
 * `git archive` honours `export-ignore` in `.gitattributes`, so the tree the
 * scanners read can hold fewer files than `ls-tree` lists. Coverage has to be
 * measured against what was unpacked, or an ignored file is reported as read by a
 * scanner that never saw it.
 */
export function listUnpacked(root: string): string[] {
  const files: string[] = [];
  const walk = (dir: string, prefix: string): void => {
    let entries: import('node:fs').Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) {
        if (entry.name === '.git') continue;
        walk(join(dir, entry.name), path);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        // `git archive` stores a symlink as a symlink and tar recreates it, so a
        // linked source file is unpacked and readable.
        files.push(path);
      }
    }
  };
  walk(root, '');
  return files.sort();
}

/**
 * The commit a staged change would create, and the commit it would land on.
 *
 * A pre-commit hook has to judge the index, not the worktree: the index is what
 * the commit will hold. `git write-tree` names the index's tree, and
 * `git commit-tree` wraps it in a commit object without moving any ref and
 * without running hooks, so the same `git archive` path the pull request check
 * uses reads exactly what would be committed. The commit object is left dangling
 * for git's own garbage collection; no ref points at it.
 *
 * A conflicted index makes `write-tree` fail, which is the right answer: there is
 * no tree to judge while a merge is unfinished, and this reports that as a
 * `GitError` rather than judging half a resolution.
 */
export function stagedCommit(repo: string): { base: string; head: string; firstCommit: boolean } {
  const tree = String(git(repo, ['write-tree'])).trim();

  let base: string;
  let firstCommit = false;
  try {
    base = resolveCommit(repo, 'HEAD');
  } catch {
    // A repository with no commit yet: the index is the whole history, so the
    // base is a commit holding the empty tree.
    const emptyTree = String(git(repo, ['hash-object', '-t', 'tree', '--stdin'], 'utf8')).trim();
    base = String(git(repo, ['commit-tree', emptyTree, '-m', 'arniko: empty base'])).trim();
    firstCommit = true;
  }

  const head = String(
    git(repo, ['commit-tree', tree, '-p', base, '-m', 'arniko: the staged index']),
  ).trim();

  return { base, head, firstCommit };
}

/** A directory to unpack one side into, removed by `disposeTree`. */
export function prepareTree(parent: string, side: string): string {
  const directory = join(parent, side);
  rmSync(directory, { recursive: true, force: true });
  mkdirSync(directory, { recursive: true });
  return directory;
}

export function disposeTree(directory: string): void {
  rmSync(directory, { recursive: true, force: true });
}
