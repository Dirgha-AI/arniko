/**
 * An immutable snapshot of one side of a change.
 *
 * A reviewer is given text to read and nothing else: no shell, no network, no
 * write. The physical guarantee is this module. A commit is materialised with
 * `git archive`, so the bytes cannot move while the review reads them; a
 * directory is copied to a private temporary tree first, because a reviewer that
 * read the working tree could cite a line the next edit removes.
 *
 * Every read is checked twice: the path must be one the tree's own manifest
 * lists, and its real path must still be inside the snapshot. A symlink that
 * points at `/etc/passwd` is in the tree and would otherwise be readable, which
 * is the difference between a citation and an escape.
 */

import { cpSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { join, relative, resolve, isAbsolute, sep } from 'node:path';
import { openTree, resolveTreeSource, type TreeIndex } from '../ci/tree.js';
import { CiUsageError } from '../ci/types.js';

export interface Snapshot {
  kind: 'commit' | 'directory';
  label: string;
  /** A commit sha, or `tree:<digest>` for a directory. */
  id: string;
  digest: string;
  /** The private directory the snapshot was materialised into. */
  root: string;
  /** Every path the tree holds, as the manifest lists them. */
  paths: ReadonlySet<string>;
  /** Every path with the id of the content it holds, so two snapshots compare by bytes. */
  entries: ReadonlyMap<string, string>;
  /** The file's text, or null when the snapshot does not hold it or refuses to read it. */
  read(path: string): string | null;
}

/** True when `child` sits under `parent`, segment by segment. */
function inside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/**
 * The real path of a file in the snapshot, or null when it leaves the snapshot.
 *
 * `realpathSync` resolves every link on the way, so a symlink committed into the
 * tree cannot be used to read outside it. The manifest check runs first: a path
 * nobody listed is a path the review was never given.
 */
function readable(root: string, path: string): string | null {
  if (path === '' || path.includes('\u0000') || isAbsolute(path)) return null;
  const full = resolve(root, path);
  if (!inside(root, full)) return null;
  try {
    const real = realpathSync(full);
    if (!inside(realpathSync(root), real)) return null;
    if (!lstatSync(real).isFile()) return null;
    return real;
  } catch {
    return null;
  }
}

function wrap(tree: TreeIndex): Snapshot {
  const paths = new Set(tree.entries.keys());
  return {
    kind: tree.kind,
    label: tree.label,
    id: tree.id,
    digest: tree.digest,
    root: tree.root,
    paths,
    entries: tree.entries,
    read(path: string): string | null {
      if (!paths.has(path)) return null;
      const real = readable(tree.root, path);
      if (!real) return null;
      try {
        return readFileSync(real, 'utf8');
      } catch {
        // A file the manifest lists and the snapshot cannot read is not a file
        // with no text: it is a read that failed, and `null` is what the caller
        // records as unknown rather than as an empty quote.
        return null;
      }
    },
  };
}

/**
 * Copy a directory side into a private tree.
 *
 * The copy is what makes a directory snapshot immutable. `.git` is not part of
 * the tree and is skipped, the same way `src/ci/tree.ts` skips it when it
 * indexes one.
 */
function copyDirectory(source: string, destination: string): void {
  rmSync(destination, { recursive: true, force: true });
  mkdirSync(destination, { recursive: true });
  cpSync(source, destination, {
    recursive: true,
    dereference: false,
    filter: (path) => {
      const rel = relative(source, path);
      return rel === '' || !rel.split(sep).includes('.git');
    },
  });
}

/**
 * Materialise one side. The caller owns `workRoot` and removes it when the run
 * is finished; this function never deletes the snapshot under a live review.
 */
export function openSnapshot(
  repo: string,
  ref: string,
  workRoot: string,
  side: 'base' | 'head',
): Snapshot {
  const source = resolveTreeSource(repo, ref);
  if (source.kind === 'directory') {
    const destination = join(workRoot, `${side}-copy`);
    copyDirectory(source.path, destination);
    return wrap(openTree({ kind: 'directory', path: destination }, workRoot, side));
  }
  return wrap(openTree(source, workRoot, side));
}

/** A snapshot built from an in-memory tree, for tests and for callers with no git. */
export function snapshotFromFiles(files: Record<string, string>, id = 'memory'): Snapshot {
  const paths = new Set(Object.keys(files).sort());
  return {
    kind: 'directory',
    label: id,
    id,
    digest: `tree:${id}`,
    root: '',
    paths,
    entries: new Map(Object.entries(files).map(([path, text]) => [path, `len:${text.length}`])),
    read(path: string): string | null {
      return paths.has(path) ? (files[path] ?? null) : null;
    },
  };
}

/** A path a caller named and this snapshot does not hold, said out loud. */
export function refuseMissing(snapshot: Snapshot, path: string): never {
  throw new CiUsageError(
    `${path} is not in the snapshot ${snapshot.label}, so a quote about it cannot be checked`,
  );
}
