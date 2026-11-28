/**
 * Which repository a scanned tree is.
 *
 * The answer comes from the tree's own `.git/config`: the `origin` remote, read
 * as text and normalised. A tree with no remote is not guessed at, because a
 * guessed identity would attach another project's energy role to this scan's
 * findings. It reports `match: 'none'` with a reason, and the annotation says
 * the repository was not recognised.
 */

import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import { normaliseRepoId } from './corpus.js';
import type { EnergyCorpus, RepoIdentity } from './types.js';

/**
 * Read `<root>/.git/config` and return the `origin` URL, or null.
 *
 * A worktree keeps `.git` as a file holding `gitdir: <path>`, and the config
 * lives in the shared repository, so both shapes are followed. Every crew
 * thread works in a worktree, which is why the file case is not an edge case.
 */
export function readOriginRemote(root: string): string | null {
  const candidates = [join(root, '.git', 'config')];
  const gitPath = join(root, '.git');
  if (existsSync(gitPath)) {
    try {
      const marker = readFileSync(gitPath, 'utf8');
      const match = /^gitdir:\s*(.+)$/m.exec(marker);
      if (match?.[1]) {
        const gitdir = match[1].trim();
        const resolved = gitdir.startsWith('/') ? gitdir : join(root, gitdir);
        candidates.push(join(resolved, 'config'));
        const common = join(resolved, 'commondir');
        if (existsSync(common)) {
          const rel = readFileSync(common, 'utf8').trim();
          const shared = rel.startsWith('/') ? rel : join(resolved, rel);
          candidates.push(join(shared, 'config'));
        }
      }
    } catch {
      // A `.git` file we cannot read is a tree we cannot identify, which the
      // caller reports rather than guesses.
    }
  }
  candidates.push(join(root, 'config'));
  for (const path of candidates) {
    if (!existsSync(path)) continue;
    let text: string;
    try {
      text = readFileSync(path, 'utf8');
    } catch {
      continue;
    }
    const sections = text.split(/^\s*\[/m);
    for (const section of sections) {
      if (!/^remote\s+"origin"\]/.test(section.trim())) continue;
      const url = /^\s*url\s*=\s*(.+)$/m.exec(section);
      if (url?.[1]) return url[1].trim();
    }
  }
  return null;
}

/**
 * Resolve a scanned tree to a corpus record.
 *
 * `explicit` names the record directly and is used when the caller knows the
 * repository better than the remote does; it still has to exist in the corpus.
 */
export function identifyRepository(
  corpus: EnergyCorpus | null,
  options: { root?: string; explicit?: string } = {},
): RepoIdentity {
  if (options.explicit) {
    const normal = normaliseRepoId(options.explicit);
    const id = normal ? corpus?.byAlias.get(normal) ?? null : null;
    if (!id) {
      return {
        recordId: null,
        match: 'none',
        remote: null,
        reason: `--repository ${options.explicit} is not in the graph`,
      };
    }
    return { recordId: id, match: 'explicit', remote: null, reason: null };
  }

  const remote = options.root ? readOriginRemote(options.root) : null;
  if (!remote) {
    return {
      recordId: null,
      match: 'none',
      remote: null,
      reason: options.root ? `no origin remote in ${join(options.root, '.git', 'config')}` : 'no root given',
    };
  }
  const normal = normaliseRepoId(remote);
  if (!normal) {
    return { recordId: null, match: 'none', remote, reason: `origin ${remote} names no owner/repository` };
  }
  const id = corpus?.byAlias.get(normal) ?? null;
  if (!id) {
    return { recordId: null, match: 'none', remote, reason: `${normal} is not in the graph` };
  }
  return { recordId: id, match: 'remote-url', remote, reason: null };
}
