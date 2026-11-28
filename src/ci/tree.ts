/**
 * The two trees a comparison is between, each one identified.
 *
 * A side of `arniko ci` is either a commit in a repository or a directory on
 * disk: a release tarball unpacked beside the source it was built from, a vendor
 * drop, an image's root filesystem. Both are described by the same index, every
 * path the tree holds with the git blob id of its content. A commit's index comes
 * from `git ls-tree`, so nothing is read to build it; a directory's index comes
 * from hashing the files with git's own blob formula. The two kinds therefore
 * compare to each other, and one set of change rules covers every pair.
 *
 * The index is also what makes "this file did not change" a claim with evidence.
 * A path whose blob id is equal on both sides holds the same bytes, so the
 * comparison can say the change did not touch it instead of guessing from a line
 * count.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, readlinkSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  GitError,
  listUnpacked,
  materialise,
  prepareTree,
  resolveCommit,
  treeEntries,
} from './git.js';
import { CiUsageError } from './types.js';

export type TreeSource = { kind: 'commit'; repo: string; ref: string } | { kind: 'directory'; path: string };

export interface TreeIndex {
  kind: 'commit' | 'directory';
  /** How the report names this side: the ref as given, or the directory path. */
  label: string;
  /** The commit sha, or `tree:<digest>` for a directory. */
  id: string;
  /** A digest of the manifest, comparable across kinds. */
  digest: string;
  /** Every path the tree holds, with the git blob id of its content. */
  entries: Map<string, string>;
  /** Every path under `root`, which is what a scanner was able to read. */
  unpacked: string[];
  /** The directory the scanners read. */
  root: string;
}

/** Git's blob id for a buffer: the hash of `blob <length>\0<content>`. */
export function blobId(content: Buffer): string {
  return createHash('sha1')
    .update(`blob ${content.byteLength}\u0000`)
    .update(content)
    .digest('hex');
}

/**
 * An id for the whole tree, from its manifest. Two sides with the same digest
 * hold the same paths and the same content, whatever kind of side each one is, so
 * this is what "the two sides are the same tree" is decided on.
 */
function digestOf(entries: Map<string, string>): string {
  const manifest = createHash('sha256');
  for (const path of [...entries.keys()].sort()) manifest.update(`${path}\u0000${entries.get(path)}\n`);
  return `tree:${manifest.digest('hex')}`;
}

/**
 * Every file under a directory, hashed. A symlink is stored the way git stores
 * one, as a blob holding its target, and its target is not followed: a scan reads
 * through the link, but the tree holds the link. `.git` is skipped because it is
 * not part of the tree; special files are skipped because git cannot hold them.
 */
function indexDirectory(root: string): { entries: Map<string, string>; files: string[] } {
  const entries = new Map<string, string>();
  const files: string[] = [];

  const walk = (dir: string, prefix: string): void => {
    let list: import('node:fs').Dirent[];
    try {
      list = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      throw new CiUsageError(
        `${dir} could not be read while the tree was indexed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
    for (const entry of list) {
      const path = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === '.git') continue;
        walk(full, path);
        continue;
      }
      if (entry.isSymbolicLink()) {
        entries.set(path, blobId(Buffer.from(readlinkSync(full))));
        files.push(path);
        continue;
      }
      if (!entry.isFile()) continue;
      try {
        entries.set(path, blobId(readFileSync(full)));
      } catch (error) {
        // A file the walk listed and then could not read is a tree that moved
        // under the comparison. Naming it is the only honest outcome: a silent
        // skip would report the path as unchanged.
        throw new CiUsageError(
          `${full} could not be read while the tree was indexed: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
      files.push(path);
    }
  };

  walk(root, '');
  files.sort();
  return { entries, files };
}

/**
 * A side named on the command line: a ref when git resolves it as one, otherwise
 * a directory when one exists at that path.
 *
 * A ref wins over a directory of the same name, which `docs/ci.md` states,
 * because guessing which one a caller meant is how a check ends up comparing
 * something nobody named.
 */
export function resolveTreeSource(repo: string, side: string): TreeSource {
  const attempt: string[] = [];
  try {
    resolveCommit(repo, side);
    return { kind: 'commit', repo, ref: side };
  } catch (error) {
    if (!(error instanceof GitError)) throw error;
    attempt.push(`not a ref in ${repo} (${error.message})`);
  }

  const path = resolve(side);
  let directory = false;
  try {
    directory = existsSync(path) && statSync(path).isDirectory();
  } catch {
    directory = false;
  }
  if (directory) return { kind: 'directory', path };
  attempt.push(`${path} is not a directory`);

  throw new CiUsageError(
    `"${side}" is neither a commit nor a directory: ${attempt.join('; ')}. Name a commit, tag or branch, or a directory to compare as a tree.`,
  );
}

/**
 * Index one side. A commit is unpacked into `workRoot/<side>` with `git archive`,
 * because that is what the scanners read and what honours `export-ignore`; a
 * directory is read where it is, since nothing has to unwrap it.
 */
export function openTree(source: TreeSource, workRoot: string, side: 'base' | 'head'): TreeIndex {
  if (source.kind === 'directory') {
    if (!existsSync(source.path)) {
      throw new CiUsageError(`${source.path} does not exist, so there is no tree to compare`);
    }
    const { entries, files } = indexDirectory(source.path);
    const digest = digestOf(entries);
    return {
      kind: 'directory',
      label: source.path,
      id: digest,
      digest,
      entries,
      unpacked: [...files],
      root: source.path,
    };
  }

  const commit = resolveCommit(source.repo, source.ref);
  const root = prepareTree(workRoot, side);
  materialise(source.repo, commit, root);
  const entries = treeEntries(source.repo, commit);
  return {
    kind: 'commit',
    label: source.ref,
    id: commit,
    digest: digestOf(entries),
    entries,
    unpacked: listUnpacked(root),
    root,
  };
}

export interface TreeDelta {
  /** Paths the head tree holds and the base tree does not. */
  added: string[];
  /** Paths the base tree held and the head tree does not. */
  removed: string[];
  /** Paths both hold with different content. */
  modified: string[];
}

/**
 * What changed between two trees, by content and not by line count. A path whose
 * blob id differs, or that only one side holds, is a path the change touched.
 *
 * A file mode change (a chmod) is not a change here: no scanner reads a mode, and
 * calling one a change would report a file as touched when its bytes are equal.
 */
export function changedPaths(base: TreeIndex, head: TreeIndex): TreeDelta {
  const added: string[] = [];
  const removed: string[] = [];
  const modified: string[] = [];

  for (const [path, object] of base.entries) {
    const atHead = head.entries.get(path);
    if (atHead === undefined) removed.push(path);
    else if (atHead !== object) modified.push(path);
  }
  for (const path of head.entries.keys()) {
    if (!base.entries.has(path)) added.push(path);
  }

  return { added: added.sort(), removed: removed.sort(), modified: modified.sort() };
}
