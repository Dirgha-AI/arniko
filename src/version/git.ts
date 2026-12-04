/**
 * The git facts a frozen benchmark or a version report may cite.
 *
 * A commit nobody recorded is not provenance, and a tag is a claim that the tree
 * at that commit is the release. This reader answers both without changing the
 * repository, and answers "unknown" rather than inventing a commit when git is
 * absent or the directory is not a repository.
 */

import { spawnSync } from 'node:child_process';

export interface GitState {
  available: boolean;
  /** Why the state is unavailable, in a sentence. Null when it was read. */
  reason: string | null;
  commit: string | null;
  shortCommit: string | null;
  branch: string | null;
  /** The tag that points at HEAD exactly, or null when HEAD is not a release. */
  tag: string | null;
  /** The nearest tag behind HEAD, which is what a release number is compared with. */
  nearestTag: string | null;
  describe: string | null;
  /** True when the worktree or index differs from HEAD. */
  dirty: boolean | null;
  /** Commits between HEAD and the nearest tag, when git reports one. */
  aheadOfTag: number | null;
}

function run(repo: string, args: string[]): string | null {
  const result = spawnSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (result.status !== 0) return null;
  const text = String(result.stdout ?? '').trim();
  return text === '' ? null : text;
}

function versionOfTag(tag: string): string | null {
  const stripped = tag.replace(/^v/, '');
  const match = /^(\d+\.\d+\.\d+)/.exec(stripped);
  return match?.[1] ?? null;
}

export { versionOfTag };

export function readGitState(repo: string): GitState {
  const commit = run(repo, ['rev-parse', 'HEAD']);
  if (commit === null) {
    return {
      available: false,
      reason: `no git commit at ${repo}; it is not a repository with a HEAD, or git is not installed`,
      commit: null,
      shortCommit: null,
      branch: null,
      tag: null,
      nearestTag: null,
      describe: null,
      dirty: null,
      aheadOfTag: null,
    };
  }

  const describe = run(repo, ['describe', '--tags', '--always', '--dirty']);
  const ahead = describe === null ? null : /-(\d+)-g[0-9a-f]+/.exec(describe);
  const nearestTag = run(repo, ['describe', '--tags', '--abbrev=0', 'HEAD']);
  const status = spawnSync('git', ['-C', repo, 'status', '--porcelain'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  return {
    available: true,
    reason: null,
    commit,
    shortCommit: commit.slice(0, 7),
    branch: run(repo, ['rev-parse', '--abbrev-ref', 'HEAD']),
    tag: run(repo, ['describe', '--tags', '--exact-match', 'HEAD']),
    nearestTag,
    describe,
    dirty: status.status === 0 ? String(status.stdout ?? '').trim() !== '' : null,
    aheadOfTag: ahead?.[1] !== undefined ? Number(ahead[1]) : nearestTag !== null ? 0 : null,
  };
}
