/**
 * Which repository a tree is, for the shapes a working checkout really has.
 *
 * A crew thread works in a git worktree, where `.git` is a file holding
 * `gitdir:` rather than a directory. Identifying only the directory shape
 * reported every worktree as having no origin remote.
 */

import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadCorpus } from '../../src/knowledge/corpus.js';
import { identifyRepository, readOriginRemote } from '../../src/knowledge/identity.js';
import { makeRecord, writeGraph } from './helpers.js';

const config = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = git@github.com:acme/widget.git\n';

describe('readOriginRemote', () => {
  it('reads a normal checkout', () => {
    const root = mkdtempSync(join(tmpdir(), 'wt-dir-'));
    mkdirSync(join(root, '.git'), { recursive: true });
    writeFileSync(join(root, '.git', 'config'), config);
    expect(readOriginRemote(root)).toBe('git@github.com:acme/widget.git');
  });

  it('reads a worktree, where .git is a file pointing at the shared repository', () => {
    // The real layout: <repo>/.git/worktrees/<name>, whose commondir says ../..
    const shared = mkdtempSync(join(tmpdir(), 'wt-shared-'));
    const gitdir = join(shared, '.git', 'worktrees', 'energy');
    mkdirSync(gitdir, { recursive: true });
    writeFileSync(join(shared, '.git', 'config'), config);
    writeFileSync(join(gitdir, 'commondir'), '../..\n');
    const worktree = mkdtempSync(join(tmpdir(), 'wt-work-'));
    writeFileSync(join(worktree, '.git'), `gitdir: ${gitdir}\n`);
    expect(readOriginRemote(worktree)).toBe('git@github.com:acme/widget.git');
  });

  it('returns null when there is no origin, rather than a guess', () => {
    const root = mkdtempSync(join(tmpdir(), 'wt-none-'));
    mkdirSync(join(root, '.git'), { recursive: true });
    writeFileSync(join(root, '.git', 'config'), '[core]\n\tbare = false\n');
    expect(readOriginRemote(root)).toBeNull();
  });
});

describe('identifyRepository', () => {
  it('resolves a worktree to its record', () => {
    const corpus = loadCorpus(writeGraph([makeRecord()])).corpus;
    const shared = mkdtempSync(join(tmpdir(), 'id-shared-'));
    const gitdir = join(shared, '.git', 'worktrees', 'energy');
    mkdirSync(gitdir, { recursive: true });
    writeFileSync(join(shared, '.git', 'config'), config);
    writeFileSync(join(gitdir, 'commondir'), '../..\n');
    const worktree = mkdtempSync(join(tmpdir(), 'id-work-'));
    writeFileSync(join(worktree, '.git'), `gitdir: ${gitdir}\n`);
    const identity = identifyRepository(corpus, { root: worktree });
    expect(identity.recordId).toBe('acme/widget');
    expect(identity.match).toBe('remote-url');
  });
});
