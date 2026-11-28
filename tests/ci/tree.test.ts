/**
 * Two trees, indexed.
 *
 * The claim this file exists to prove is the one the whole comparison stands on:
 * a directory's index and a commit's index are the same kind of thing. A blob id
 * computed here has to equal the id git computed for the same bytes, or a
 * directory side would report every file as changed and a commit-against-
 * directory comparison would be meaningless.
 *
 * The rest is the change rules: what counts as touched, what does not, and which
 * name a side resolves to.
 */

import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, mkdirSync as mk } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { blobId, changedPaths, openTree, resolveTreeSource } from '../../src/ci/tree.js';
import { CiUsageError } from '../../src/ci/types.js';
import { canDenyRead } from '../support/environment.js';

const worked: string[] = [];

// A 0o000 directory denies nothing to a process holding CAP_DAC_OVERRIDE, which
// is what a container's default capability set gives.
const denyRead = canDenyRead();
if (!denyRead.ok) console.warn(`[ci tree] one case skipped: ${denyRead.reason}`);

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  worked.push(dir);
  return dir;
}

function write(root: string, path: string, content: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
}

function makeRepo(files: Record<string, string>): { dir: string; commit: string; git: (...args: string[]) => string } {
  const dir = scratch('arniko-tree-repo-');
  const git = (...args: string[]): string =>
    execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=main');
  git('config', 'user.name', 'tree test');
  git('config', 'user.email', 'tree@test.invalid');
  for (const [path, content] of Object.entries(files)) write(dir, path, content);
  git('add', '--all');
  git('commit', '--quiet', '-m', 'initial');
  return { dir, commit: git('rev-parse', 'HEAD'), git };
}

describe('a tree index', () => {
  it('computes the blob id git computes for the same bytes', () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const expected = repo.git('rev-parse', 'HEAD:src/app.ts');
    expect(blobId(Buffer.from('export const a = 1;\n'))).toBe(expected);
    // Including the empty file, which is a case a length prefix gets wrong.
    expect(blobId(Buffer.from(''))).toBe(repo.git('hash-object', '-t', 'blob', '--stdin', '--no-filters'));
  });

  it('indexes a directory to the same entries git records for the same files', () => {
    const files = {
      'src/app.ts': 'export const a = 1;\n',
      'README.md': 'one\n',
      'infra/main.tf': 'resource "a" {}\n',
    };
    const repo = makeRepo(files);
    const copy = scratch('arniko-tree-copy-');
    for (const [path, content] of Object.entries(files)) write(copy, path, content);

    const fromCommit = openTree({ kind: 'commit', repo: repo.dir, ref: 'HEAD' }, scratch('arniko-work-'), 'base');
    const fromDirectory = openTree({ kind: 'directory', path: copy }, scratch('arniko-work-'), 'head');

    expect([...fromDirectory.entries.entries()].sort()).toEqual([...fromCommit.entries.entries()].sort());
    // The same content, so the two kinds agree on the tree digest even though one
    // side is a commit and the other has never been in a repository.
    expect(fromDirectory.digest).toBe(fromCommit.digest);
    expect(fromDirectory.id).toMatch(/^tree:[0-9a-f]{64}$/);
    expect(fromCommit.id).toBe(repo.commit);
  });

  it('reads through no git at all for a directory', () => {
    const root = scratch('arniko-tree-plain-');
    write(root, 'a.py', 'x = 1\n');
    const index = openTree({ kind: 'directory', path: root }, scratch('arniko-work-'), 'head');
    expect(index.entries.size).toBe(1);
    expect(index.unpacked).toEqual(['a.py']);
    expect(index.root).toBe(root);
  });

  it('indexes a symlink as its target, the way git stores one', () => {
    const repo = makeRepo({ 'real.py': 'x = 1\n' });
    symlinkSync('real.py', join(repo.dir, 'link.py'));
    repo.git('add', '--all');
    repo.git('commit', '--quiet', '-m', 'link');

    const index = openTree({ kind: 'commit', repo: repo.dir, ref: 'HEAD' }, scratch('arniko-work-'), 'base');
    const gitLinkId = repo.git('rev-parse', 'HEAD:link.py');
    expect(index.entries.get('link.py')).toBe(gitLinkId);
    expect(index.entries.get('link.py')).toBe(blobId(Buffer.from('real.py')));
  });

  it('keeps the commit id of a submodule, so two pins compare', () => {
    // The index used to record a gitlink as the fixed word 'submodule', which made
    // two different pins identical and a real change look like no change.
    const repo = makeRepo({ 'a.py': 'x = 1\n' });
    const first = repo.commit;
    repo.git('update-index', '--add', '--cacheinfo', `160000,${first},deps/lib`);
    repo.git('commit', '--quiet', '-m', 'pin one');
    const pinned = repo.git('rev-parse', 'HEAD');
    repo.git('update-index', '--add', '--cacheinfo', `160000,${pinned},deps/lib`);
    repo.git('commit', '--quiet', '-m', 'pin two');
    const second = repo.git('rev-parse', 'HEAD');

    const one = openTree({ kind: 'commit', repo: repo.dir, ref: pinned }, scratch('arniko-work-'), 'base');
    const two = openTree({ kind: 'commit', repo: repo.dir, ref: second }, scratch('arniko-work-'), 'head');

    expect(one.entries.get('deps/lib')).toBe(`gitlink:${first}`);
    expect(two.entries.get('deps/lib')).toBe(`gitlink:${pinned}`);
    expect(changedPaths(one, two)).toEqual({ added: [], removed: [], modified: ['deps/lib'] });
    expect(one.digest).not.toBe(two.digest);
  });

  it('leaves .git out of a directory tree', () => {
    const root = scratch('arniko-tree-dotgit-');
    write(root, '.git/config', '[core]\n');
    write(root, 'a.py', 'x = 1\n');
    expect([...openTree({ kind: 'directory', path: root }, scratch('arniko-work-'), 'base').entries.keys()]).toEqual([
      'a.py',
    ]);
  });

  it('gives the same tree the same digest twice, and a different one after an edit', () => {
    const root = scratch('arniko-tree-digest-');
    write(root, 'a.py', 'x = 1\n');
    const first = openTree({ kind: 'directory', path: root }, scratch('arniko-work-'), 'base');
    const again = openTree({ kind: 'directory', path: root }, scratch('arniko-work-'), 'base');
    expect(again.digest).toBe(first.digest);

    write(root, 'a.py', 'x = 2\n');
    const edited = openTree({ kind: 'directory', path: root }, scratch('arniko-work-'), 'base');
    expect(edited.digest).not.toBe(first.digest);
  });
});

describe('what changed between two trees', () => {
  it('reports a path as touched by its content, not by its line count', () => {
    const before = scratch('arniko-delta-a-');
    const after = scratch('arniko-delta-b-');
    write(before, 'same.py', 'x = 1\n');
    write(after, 'same.py', 'x = 1\n');
    write(before, 'edited.py', 'x = 1\n');
    write(after, 'edited.py', 'x = 2\n');
    write(before, 'gone.py', 'x = 1\n');
    write(after, 'added.py', 'x = 1\n');

    const base = openTree({ kind: 'directory', path: before }, scratch('arniko-work-'), 'base');
    const head = openTree({ kind: 'directory', path: after }, scratch('arniko-work-'), 'head');
    expect(changedPaths(base, head)).toEqual({
      added: ['added.py'],
      removed: ['gone.py'],
      modified: ['edited.py'],
    });
  });

  it('does not call a permission change a change', () => {
    const before = scratch('arniko-mode-a-');
    const after = scratch('arniko-mode-b-');
    write(before, 'run.sh', '#!/bin/sh\n');
    write(after, 'run.sh', '#!/bin/sh\n');
    chmodSync(join(after, 'run.sh'), 0o755);

    const base = openTree({ kind: 'directory', path: before }, scratch('arniko-work-'), 'base');
    const head = openTree({ kind: 'directory', path: after }, scratch('arniko-work-'), 'head');
    expect(changedPaths(base, head)).toEqual({ added: [], removed: [], modified: [] });
  });

  it('finds no change between a commit and a directory that holds its content', () => {
    const files = { 'src/app.ts': 'export const a = 1;\n', 'README.md': 'one\n' };
    const repo = makeRepo(files);
    const copy = scratch('arniko-tree-same-');
    for (const [path, content] of Object.entries(files)) write(copy, path, content);

    const base = openTree({ kind: 'commit', repo: repo.dir, ref: 'HEAD' }, scratch('arniko-work-'), 'base');
    const head = openTree({ kind: 'directory', path: copy }, scratch('arniko-work-'), 'head');
    expect(changedPaths(base, head)).toEqual({ added: [], removed: [], modified: [] });

    write(copy, 'src/app.ts', 'export const a = 2;\n');
    const edited = openTree({ kind: 'directory', path: copy }, scratch('arniko-work-'), 'head');
    expect(changedPaths(base, edited)).toEqual({ added: [], removed: [], modified: ['src/app.ts'] });
  });
});

describe('which name a side resolves to', () => {
  it('takes a ref as a commit', () => {
    const repo = makeRepo({ 'a.py': 'x = 1\n' });
    expect(resolveTreeSource(repo.dir, 'HEAD')).toEqual({ kind: 'commit', repo: repo.dir, ref: 'HEAD' });
  });

  it('takes an existing directory as a tree', () => {
    const root = scratch('arniko-named-');
    expect(resolveTreeSource(root, root)).toEqual({ kind: 'directory', path: root });
  });

  it('refuses a name that is neither, and says both things it tried', () => {
    const repo = makeRepo({ 'a.py': 'x = 1\n' });
    const nowhere = join(scratch('arniko-parent-'), 'no-such-tree');
    expect(() => resolveTreeSource(repo.dir, nowhere)).toThrow(CiUsageError);
    expect(() => resolveTreeSource(repo.dir, nowhere)).toThrow(/is neither a commit nor a directory/);
    expect(() => resolveTreeSource(repo.dir, nowhere)).toThrow(/not a ref/);
  });

  it('prefers a ref over a directory of the same name', () => {
    // A branch called `main` and a directory called `main` in the working tree is
    // the only ambiguous name there is. The ref wins, and the reason is written
    // down rather than left to chance.
    const repo = makeRepo({ 'a.py': 'x = 1\n' });
    repo.git('branch', 'shared-name');
    const cwd = process.cwd();
    const place = scratch('arniko-cwd-');
    mk(join(place, 'shared-name'), { recursive: true });
    try {
      process.chdir(place);
      expect(resolveTreeSource(repo.dir, 'shared-name')).toEqual({
        kind: 'commit',
        repo: repo.dir,
        ref: 'shared-name',
      });
    } finally {
      process.chdir(cwd);
    }
  });

  it.skipIf(!denyRead.ok)('refuses a directory it cannot read, rather than reporting it as unchanged', () => {
    // A skipped directory would make every file under it look unchanged, which is
    // the false clean this whole module is written to prevent.
    const root = scratch('arniko-tree-unreadable-');
    write(root, 'a.py', 'x = 1\n');
    const blocked = join(root, 'blocked');
    mk(blocked, { recursive: true });
    write(root, 'blocked/b.py', 'y = 1\n');
    chmodSync(blocked, 0o000);
    try {
      expect(() => openTree({ kind: 'directory', path: blocked }, scratch('arniko-work-'), 'base')).toThrow(
        CiUsageError,
      );
    } finally {
      chmodSync(blocked, 0o755);
    }
  });

  it('refuses a directory that vanished before it was read', () => {
    const root = scratch('arniko-vanish-');
    const missing = join(root, 'gone');
    expect(() => resolveTreeSource(root, missing)).toThrow(/is neither a commit nor a directory/);
  });
});
