/**
 * `arniko ci` against a real repository.
 *
 * The scan is a seam, so these cases exercise the whole pipeline — git unpacking,
 * the head file list, the census, the diff, the gate — with hand-built documents
 * standing in for scanner output. That is the point: the file list comes from
 * `git ls-tree` and the deletion is a deletion in a real commit, so the rule
 * "a deleted file resolves and a stopped scanner does not" is proved against git
 * rather than against a mock of git.
 *
 * The three cases the task names are all here, plus the two ways a gate has to
 * refuse to answer.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCi, type CiScan } from '../../src/ci/run.js';
import { parseFailOn } from '../../src/ci/gate.js';
import { renderCiComment } from '../../src/ci/comment.js';
import { renderCiSummary } from '../../src/ci/summary.js';
import type { CiResult } from '../../src/ci/types.js';
import { loadRuleSet } from '../../src/detectors/ruleEngine.js';
import { listUnpacked } from '../../src/ci/git.js';
import { COMPLETED, SECRETS_SKIPPED, SQLI, documentFor, type DocumentSpec } from './fixtures.js';

interface Repo {
  dir: string;
  commit(message: string): string;
  write(path: string, content: string): void;
  remove(path: string): void;
}

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeRepo(files: Record<string, string>): Repo {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-ci-repo-'));
  worked.push(dir);
  const git = (...args: string[]): string => {
    try {
      return execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim();
    } catch (error) {
      const stderr = (error as { stderr?: string }).stderr ?? '';
      throw new Error(`git ${args.join(' ')} failed: ${stderr || String(error)}`);
    }
  };

  git('init', '--quiet', '--initial-branch=main');
  git('config', 'user.name', 'ci test');
  git('config', 'user.email', 'ci@test.invalid');
  git('config', 'commit.gpgsign', 'false');

  const repo: Repo = {
    dir,
    write(path, content) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), content);
    },
    remove(path) {
      rmSync(join(dir, path), { force: true });
    },
    commit(message) {
      git('add', '--all');
      // Every commit is real: a case that only needs a new ref gets an empty one.
      git('commit', '--quiet', '--allow-empty', '-m', message);
      return git('rev-parse', 'HEAD');
    },
  };

  for (const [path, content] of Object.entries(files)) repo.write(path, content);
  repo.commit('initial');
  return repo;
}

function run(
  repo: Repo,
  base: string,
  head: string,
  scans: { base: DocumentSpec; head: DocumentSpec },
  options: { failOn?: string } = {},
): Promise<CiResult> {
  const scan: CiScan = async ({ side }) => ({ document: await documentFor(scans[side]) });
  return runCi(
    {
      repo: repo.dir,
      base,
      head,
      failOn: parseFailOn(options.failOn ?? 'reachable:critical'),
      scope: 'diff',
      rulesFor: () => [],
      rulesSource: null,
      tools: [],
      graph: 'off',
    },
    scan,
  );
}

describe('arniko ci against a repository', () => {
  it('reports a new finding and fails the build on it', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/app.ts', 'export const a = 2;\n');
    const head = repo.commit('head with a finding');

    const result = await run(
      repo,
      base,
      head,
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      },
      { failOn: 'exploitable:critical' },
    );

    expect(result.diff.counts.new).toBe(1);
    expect(result.gate).toMatchObject({ outcome: 'policy_failed', exitCode: 1 });
    // The legacy callback supplies no execution projection; do not invent a successful one.
    expect(result.execution).toBeUndefined();
    expect(renderCiComment(result)).toContain('Gate: failed.');
  });

  it('does not fail the build when the finding improved to unreachable', async () => {
    const repo = makeRepo({ 'src/db.ts': 'export function query() {}\n' });
    const base = repo.commit('base');
    repo.write('src/db.ts', 'export function query() { /* parameterised */ }\n');
    const head = repo.commit('parameterised');

    const result = await run(
      repo,
      base,
      head,
      {
        base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
        head: { findings: [{ ...SQLI, state: 'unreachable' }], scanners: COMPLETED },
      },
      { failOn: 'exploitable:critical,reachable:critical' },
    );

    expect(result.diff.counts.state_changed).toBe(1);
    expect(result.diff.changes[0]?.direction).toBe('improved');
    expect(result.gate).toMatchObject({ outcome: 'pass', exitCode: 0 });
  });

  it('resolves a finding whose file the commit deleted', async () => {
    const repo = makeRepo({ 'src/gone.ts': 'export const leak = 1;\n', 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.remove('src/gone.ts');
    const head = repo.commit('delete the file');

    const result = await run(repo, base, head, {
      base: { findings: [{ ...SQLI, file: 'src/gone.ts' }], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    const change = result.diff.changes.find((entry) => entry.kind === 'disappeared');
    expect(change?.disposition?.disposition).toBe('resolved');
    expect(change?.disposition?.evidence).toBe('file_deleted');
    expect(result.gate.outcome).toBe('pass');
    expect(renderCiComment(result)).toContain('### Resolved (1)');
  });

  it('does not resolve a finding when the scanner stopped, and does not pass the build', async () => {
    const repo = makeRepo({ 'src/kept.ts': 'export const token = "x";\n' });
    const base = repo.commit('base');
    repo.write('src/kept.ts', 'export const token = "y";\n');
    const head = repo.commit('rotate the token');

    const result = await run(repo, base, head, {
      base: { findings: [{ ...SQLI, file: 'src/kept.ts', scanner: 'betterleaks' }], scanners: COMPLETED },
      head: { findings: [], scanners: SECRETS_SKIPPED },
    });

    const change = result.diff.changes.find((entry) => entry.kind === 'disappeared');
    expect(change?.disposition?.disposition).toBe('not_verified');
    expect(change?.disposition?.code).toBe('scanner_not_completed');
    expect(result.diff.counts.resolved).toBe(0);
    // A scanner that ran against the base and not at head means the comparison
    // cannot be trusted, so the build does not pass.
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });

    const comment = renderCiComment(result);
    expect(comment).not.toContain('### Resolved');
    expect(comment).toContain('### Not verified (1)');
  });

  it('is inconclusive when no scanner completed at head', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/app.ts', 'export const b = 1;\n');
    const head = repo.commit('again');

    const result = await run(repo, base, head, {
      base: { findings: [], scanners: COMPLETED },
      head: {
        findings: [],
        scanners: [{ tool: 'opengrep', status: 'skipped', durationMs: 0, findings: 0, reason: 'opengrep: not found' }],
      },
    });

    expect(result.gate.outcome).toBe('inconclusive');
    expect(result.gate.inconclusive.map((entry) => entry.code)).toEqual(
      expect.arrayContaining(['no_scanners_completed', 'coverage_regressed']),
    );
  });

  it('refuses to pass when nothing read the files the change touched', async () => {
    // The two in-process scanners complete, so `coverage.completed` is not zero,
    // and neither is wired to read a source file. A pass here would be a green
    // build on an empty result.
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/app.ts', 'export const a = 2;\n');
    const head = repo.commit('head');

    const result = await run(repo, base, head, {
      base: {
        findings: [],
        scanners: [{ tool: 'indirect-injection', status: 'completed', durationMs: 1, findings: 0 }],
      },
      head: {
        findings: [],
        scanners: [{ tool: 'indirect-injection', status: 'completed', durationMs: 1, findings: 0 }],
      },
    });

    expect(result.changed).toMatchObject({ total: 1, unread: ['src/app.ts'] });
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
    expect(result.gate.inconclusive.map((entry) => entry.code)).toContain('changed_files_not_analysed');

    const comment = renderCiComment(result);
    expect(comment).toContain('Changed: the one file this change touched was not read by a completed scanner (ts).');
  });

  it('does not gate a change that only touches a file no scanner could read', async () => {
    // The repository has source a scanner reads, and the change touches only an
    // image. That is not a change nothing looked at: the readable part of the tree
    // was read, and the image is named in the census.
    const repo = makeRepo({ 'assets/logo.png': 'binary-ish\n', 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('assets/logo.png', 'binary-ish, redrawn\n');
    const head = repo.commit('redraw');

    const result = await run(repo, base, head, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    expect(result.comparable).toBe(1);
    expect(result.changed).toMatchObject({ total: 0, unread: [] });
    expect(result.gate.outcome).toBe('pass');
    // The census still says the file was not read; it is just not a gate.
    expect(result.census.gaps).toContainEqual({ reason: 'not_text', count: 1, extensions: ['png'], examples: ['assets/logo.png'] });
    // The change is named in the section that promises not to be silent about it.
    expect(result.notCompared.notScannable).toEqual(['assets/logo.png']);
    expect(renderCiComment(result)).toContain('assets/logo.png');
  });

  it('refuses to pass two different trees when nothing in either could be read', async () => {
    // A repository whose whole content is data files. The head scan ran and found
    // nothing because nothing was readable, and a pass here would be a pipeline
    // reading "no findings" from a comparison that read nothing.
    const repo = makeRepo({ 'assets/logo.png': 'binary-ish\n' });
    const base = repo.commit('base');
    repo.write('assets/logo.png', 'binary-ish, redrawn\n');
    const head = repo.commit('redraw');

    const result = await run(repo, base, head, {
      base: {
        findings: [],
        scanners: [{ tool: 'indirect-injection', status: 'completed', durationMs: 1, findings: 0 }],
      },
      head: {
        findings: [],
        scanners: [{ tool: 'indirect-injection', status: 'completed', durationMs: 1, findings: 0 }],
      },
    });

    expect(result.comparable).toBe(0);
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
    expect(result.gate.inconclusive.map((entry) => entry.code)).toContain('nothing_comparable');
  });

  it('does not count a deleted file as a file nothing read', async () => {
    const repo = makeRepo({ 'src/gone.ts': 'export const leak = 1;\n', 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.remove('src/gone.ts');
    const head = repo.commit('delete it');

    const result = await run(repo, base, head, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    expect(result.changed).toMatchObject({ total: 0, unread: [] });
    expect(result.gate.outcome).toBe('pass');
  });

  it('does not count a file .gitattributes keeps out of the archive as read', async () => {
    // `git archive` honours `export-ignore`, so ls-tree lists a file the scanners
    // never received. Coverage measured on the declared tree would call it read.
    const repo = makeRepo({
      '.gitattributes': 'tests export-ignore\n',
      'src/app.ts': 'export const a = 1;\n',
      'tests/test_app.py': 'password = "hunter2"\n',
    });
    const base = repo.commit('base');
    repo.write('tests/test_app.py', 'password = "hunter3"\n');
    const head = repo.commit('change the fixture');

    const result = await run(repo, base, head, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    expect(result.census).toMatchObject({ total: 3, analysed: 2 });
    expect(result.census.gaps).toEqual([
      { reason: 'not_unpacked', count: 1, extensions: ['py'], examples: ['tests/test_app.py'] },
    ]);
    // The change touched that file, and nothing read it.
    expect(result.changed).toMatchObject({ total: 1, unread: ['tests/test_app.py'] });
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
  });

  it('does not resolve a finding a fresh .gitattributes line hides from the archive', async () => {
    // One line of .gitattributes must not be able to silence a finding. The file
    // is still in the commit; it just never reaches the scanners.
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n', 'tests/x.py': 'query = "select 1"\n' });
    const base = repo.commit('base');
    repo.write('.gitattributes', 'tests export-ignore\n');
    const head = repo.commit('ignore the tests directory');

    const result = await run(repo, base, head, {
      base: { findings: [{ ...SQLI, file: 'tests/x.py' }], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    const change = result.diff.changes.find((entry) => entry.kind === 'disappeared');
    expect(change?.disposition?.disposition).toBe('not_verified');
    expect(change?.disposition?.code).toBe('file_not_analysed');
    expect(result.diff.counts.resolved).toBe(0);
    expect(result.gate.outcome).toBe('inconclusive');
    expect(renderCiComment(result)).not.toContain('### Resolved');
  });

  it('counts a symlinked source file as unpacked, because git archive recreates the link', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-ci-link-'));
    worked.push(dir);
    writeFileSync(join(dir, 'real.py'), 'x = 1\n');
    symlinkSync('real.py', join(dir, 'link.py'));

    expect(listUnpacked(dir)).toEqual(['link.py', 'real.py']);
  });

  it('reads the rules for each side from its own commit, so a new exclusion is visible', async () => {
    const rules = (id: string) =>
      JSON.stringify({
        version: 1,
        rules: [
          {
            id,
            action: 'suppress',
            match: [{ field: 'file', operator: 'contains', value: 'src/db.ts' }],
          },
        ],
      });
    const repo = makeRepo({ 'src/db.ts': 'export const a = 1;\n', 'arniko-rules.json': JSON.stringify({ version: 1, rules: [] }) });
    const base = repo.commit('base');
    repo.write('arniko-rules.json', rules('db-is-ours'));
    const head = repo.commit('suppress the db finding');

    // The base commit has no such rule, so its scan keeps the finding `present`;
    // the head commit excludes it. The comparison has to say so.
    const scan: CiScan = async ({ rules: sideRules }) => ({
      document: await documentFor({
        findings: [{ ...SQLI, state: sideRules.length > 0 ? 'not_applicable' : 'present' }],
        scanners: COMPLETED,
      }),
      applied: sideRules.map((rule) => ({ ruleId: rule.id, action: 'suppress' as const, matched: 1 })),
    });

    const result = await runCi(
      {
        repo: repo.dir,
        base,
        head,
        failOn: parseFailOn('reachable:critical'),
        scope: 'diff',
        rulesFor: (_side, tree) => {
          const file = join(tree, 'arniko-rules.json');
          return existsSync(file) ? loadRuleSet(file) : [];
        },
        rulesSource: 'arniko-rules.json',
        tools: [],
        graph: 'off',
      },
      scan,
    );

    expect(result.rules.map((entry) => entry.ruleId)).toEqual(['db-is-ours']);
    expect(result.diff.counts).toMatchObject({ state_changed: 1, unchanged: 0 });
    expect(result.diff.changes[0]?.direction).toBe('improved');
    expect(renderCiComment(result)).toContain('Present → Not applicable (improved)');
  });

  it('resolves a dependency finding on a manifest the dependency scanner really read', async () => {
    // trivy reads requirements.txt. A census that said otherwise would label a
    // genuinely fixed dependency finding as not verified and stop the build — a
    // wrong label that blocks on true evidence.
    const repo = makeRepo({ 'requirements.txt': 'flask==2.0.0\n' });
    const base = repo.commit('base');
    repo.write('requirements.txt', 'flask==3.1.0\n');
    const head = repo.commit('upgrade');

    const result = await run(repo, base, head, {
      base: {
        findings: [
          { ...SQLI, file: 'requirements.txt', line: 1, scanner: 'trivy', title: 'Vulnerable dependency' },
        ],
        scanners: [{ tool: 'trivy', status: 'completed', durationMs: 10, findings: 1 }],
      },
      head: {
        findings: [],
        scanners: [{ tool: 'trivy', status: 'completed', durationMs: 10, findings: 0 }],
      },
    });

    const change = result.diff.changes.find((entry) => entry.kind === 'disappeared');
    expect(change?.disposition?.disposition).toBe('resolved');
    expect(result.gate.outcome).toBe('pass');
  });

  it('refuses a ref that is not a commit', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const head = repo.commit('base');
    await expect(
      run(repo, 'no-such-branch', head, {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [], scanners: COMPLETED },
      }),
    ).rejects.toThrow(/git rev-parse/);
  });

  it('writes a summary that matches the comment', async () => {
    const repo = makeRepo({ 'src/db.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/db.ts', 'export const a = 2;\n');
    const head = repo.commit('head');

    const result = await run(
      repo,
      base,
      head,
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      },
      { failOn: 'exploitable:critical' },
    );

    const summary = JSON.parse(renderCiSummary(result)) as {
      schema: string;
      verdict: { outcome: string; exitCode: number };
      changes: { new: Array<{ change: string; state: string; file: string }> };
      files: { comparable: number; changed: { total: number } };
      base: { source: { kind: string; label: string; id: string } };
      head: { source: { kind: string; label: string; id: string } };
    };

    expect(summary.schema).toBe('arniko.ci/2');
    expect(summary.verdict).toMatchObject({ outcome: 'policy_failed', exitCode: 1 });
    expect(summary.changes.new[0]).toMatchObject({ change: 'new', state: 'exploitable', file: 'src/db.ts' });
    expect(summary.files.changed).toMatchObject({ total: 1 });
    expect(summary.head).toMatchObject({ files: { total: 1, analysed: 1 } });
    expect(summary.base.source.id).toBe(base);
    expect(summary.head.source.id).toBe(head);
  });

  it('counts a file the scanners were not wired to read as not analysed', async () => {
    const repo = makeRepo({ 'src/main.zz': 'not a language\n', 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/app.ts', 'export const a = 2;\n');
    const head = repo.commit('head');

    const result = await run(repo, base, head, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    expect(result.census).toMatchObject({ total: 2, analysed: 1 });
    expect(result.census.gaps).toEqual([
      { reason: 'unsupported_type', count: 1, extensions: ['zz'], examples: ['src/main.zz'] },
    ]);
  });
});

/**
 * Two trees, and the evidence each side needs.
 *
 * A directory side has no commit and no git, which is why the comparison cannot
 * be built on `git diff`: the change is decided by content, per path. The cases
 * below compare two directories, compare a commit against a directory, and check
 * the two lists that answer "what did the comparison not cover".
 */
describe('arniko ci against two trees', () => {
  function makeDirectory(files: Record<string, string>): string {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-ci-tree-'));
    worked.push(dir);
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), content);
    }
    return dir;
  }

  async function runOn(
    request: { repo: string; base: string; head: string; report?: CiResult['report'] },
    scans: { base: DocumentSpec; head: DocumentSpec },
    options: { failOn?: string } = {},
  ): Promise<CiResult> {
    const scan: CiScan = async ({ side }) => ({ document: await documentFor(scans[side]) });
    return runCi(
      {
        repo: request.repo,
        base: request.base,
        head: request.head,
        failOn: parseFailOn(options.failOn ?? 'reachable:critical'),
        scope: 'diff',
        rulesFor: () => [],
        rulesSource: null,
        tools: [],
        graph: 'off',
        report: request.report ?? 'full',
      },
      scan,
    );
  }

  it('compares two directories with no repository at all', async () => {
    const before = makeDirectory({ 'src/app.ts': 'export const a = 1;\n', 'README.md': 'one\n' });
    const after = makeDirectory({ 'src/app.ts': 'export const a = 2;\n', 'README.md': 'one\n', 'src/new.ts': 'x\n' });

    const result = await runOn(
      { repo: before, base: before, head: after },
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [{ ...SQLI, file: 'src/new.ts' }], scanners: COMPLETED },
      },
    );

    expect(result.base).toMatchObject({ kind: 'directory', label: before });
    expect(result.head).toMatchObject({ kind: 'directory', label: after });
    // The change is one modified file and one added one. README.md is equal on
    // both sides by content, which is the claim a line count could not make.
    expect(result.changed.total).toBe(2);
    expect(result.notCompared).toMatchObject({ added: 1, removed: 0 });
    expect(result.diff.changes[0]?.appearance).toMatchObject({ disposition: 'introduced', evidence: 'file_added' });
  });

  it('treats an identical directory and commit as the same tree', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n', 'README.md': 'one\n' });
    const base = repo.commit('base');
    const copy = makeDirectory({ 'src/app.ts': 'export const a = 1;\n', 'README.md': 'one\n' });

    const same = await runOn(
      { repo: repo.dir, base, head: copy },
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [], scanners: COMPLETED },
      },
    );
    expect(same.changed.total).toBe(0);

    writeFileSync(join(copy, 'src/app.ts'), 'export const a = 2;\n');
    const changed = await runOn(
      { repo: repo.dir, base, head: copy },
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [], scanners: COMPLETED },
      },
    );
    expect(changed.changed.total).toBe(1);
    expect(changed.head.kind).toBe('directory');
  });

  it('will not call a finding introduced when the base scanner was never asked', async () => {
    const repo = makeRepo({ 'src/db.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    repo.write('src/db.ts', 'export const a = 2;\n');
    const head = repo.commit('head');

    const result = await runOn({ repo: repo.dir, base, head }, {
      // opengrep ran at head and was not requested at base; betterleaks ran on
      // both, so the run as a whole looks healthy.
      base: {
        findings: [],
        scanners: [{ tool: 'betterleaks', status: 'completed', durationMs: 1, findings: 0 }],
      },
      head: {
        findings: [{ ...SQLI, state: 'exploitable' }],
        scanners: [
          { tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 },
          { tool: 'betterleaks', status: 'completed', durationMs: 1, findings: 0 },
        ],
      },
    });

    const change = result.diff.changes.find((entry) => entry.kind === 'new');
    expect(change?.appearance?.disposition).toBe('not_proven');
    expect(change?.appearance?.code).toBe('base_scanner_not_completed');
    expect(result.diff.counts).toMatchObject({ new: 1, introduced: 0, not_proven: 1 });
    expect(result.notCompared.scannersOnlyAtHead.map((entry) => entry.id)).toEqual(['opengrep']);
    // The gate judges the head state and ignores provenance, so a policy that
    // names the state still fails on an unproven appearance.
    const strict = await runOn({ repo: repo.dir, base, head }, {
      base: {
        findings: [],
        scanners: [{ tool: 'betterleaks', status: 'completed', durationMs: 1, findings: 0 }],
      },
      head: {
        findings: [{ ...SQLI, state: 'exploitable' }],
        scanners: [
          { tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 },
          { tool: 'betterleaks', status: 'completed', durationMs: 1, findings: 0 },
        ],
      },
    }, { failOn: 'exploitable:critical' });
    expect(strict.diff.counts).toMatchObject({ introduced: 0, not_proven: 1 });
    expect(strict.gate).toMatchObject({ outcome: 'policy_failed', exitCode: 1 });
  });

  it('names the files the change touched that no run read', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n', 'infra/main.tf': 'resource "a" {}\n' });
    const base = repo.commit('base');
    repo.write('infra/main.tf', 'resource "b" {}\n');
    const head = repo.commit('head');

    // Both runs asked only a scanner that reads no repository file, so the change
    // to the Terraform file was read by nothing on either side.
    const result = await runOn({ repo: repo.dir, base, head }, {
      base: { findings: [], scanners: [{ tool: 'slsa-model', status: 'completed', durationMs: 1, findings: 0 }] },
      head: { findings: [], scanners: [{ tool: 'slsa-model', status: 'completed', durationMs: 1, findings: 0 }] },
    });

    expect(result.notCompared.unreadBoth).toEqual(['infra/main.tf']);
    expect(result.changed.unreadAtBase).toEqual(['infra/main.tf']);
    expect(renderCiComment(result)).toContain('read by no scanner on either side');
  });

  it('names a changed file the base run did not read, so a finding in it is not called introduced', async () => {
    const repo = makeRepo({ 'infra/main.tf': 'resource "a" {}\n' });
    const base = repo.commit('base');
    repo.write('infra/main.tf', 'resource "b" {}\n');
    const head = repo.commit('head');

    // The two jobs asked different tools: the base job asked only a scanner that
    // reads no repository file, and the head job asked one that reads this
    // Terraform file. A two-run comparison cannot tell a new finding from one the
    // base job was never able to see, and the report has to say which file that
    // is.
    const result = await runOn({ repo: repo.dir, base, head }, {
      base: {
        findings: [],
        scanners: [{ tool: 'slsa-model', status: 'completed', durationMs: 1, findings: 0 }],
      },
      head: {
        findings: [{ ...SQLI, file: 'infra/main.tf', line: 1, title: 'Open ingress' }],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 }],
      },
    });

    expect(result.notCompared.baseUnread).toEqual(['infra/main.tf']);
    expect(result.changed.unreadAtBase).toEqual(['infra/main.tf']);
    expect(result.diff.counts.not_proven).toBe(1);
    expect(result.diff.changes[0]?.appearance).toMatchObject({
      disposition: 'not_proven',
      code: 'base_scanner_not_completed',
    });

    const comment = renderCiComment(result);
    expect(comment).toContain('was read at head and not at base');
    expect(comment).toContain('infra/main.tf');
  });

  it('does not count a vendored file towards the files both runs read', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n', 'node_modules/lib/index.js': 'x\n' });
    const base = repo.commit('base');
    repo.write('src/app.ts', 'export const a = 2;\n');
    const head = repo.commit('head');

    const result = await runOn({ repo: repo.dir, base, head }, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    // The vendored file is skipped as generated, so no scanner read it, and a
    // denominator that counted it would claim coverage that did not happen.
    expect(result.comparable).toBe(1);
    expect(result.census.gaps.map((gap) => gap.reason)).toContain('excluded_path');
  });

  it('treats a moved submodule pin as a change, and refuses to pass it', async () => {
    // A gitlink is a commit id, not a file. An index that recorded it as a fixed
    // word made two different pins identical, so a change `main` refused to judge
    // exited green here.
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const base = repo.commit('base');
    const git = (...args: string[]): string =>
      execFileSync('git', ['-C', repo.dir, ...args], { encoding: 'utf8' }).trim();
    // `git add --all` would drop the gitlink, because there is no directory at
    // that path. The pin is staged with `--cacheinfo` and committed as it stands.
    git('update-index', '--add', '--cacheinfo', `160000,${base},deps/lib`);
    git('commit', '--quiet', '-m', 'pin one');
    const pinned = git('rev-parse', 'HEAD');
    git('update-index', '--add', '--cacheinfo', `160000,${pinned},deps/lib`);
    git('commit', '--quiet', '-m', 'pin two');
    const head = git('rev-parse', 'HEAD');

    const result = await runOn({ repo: repo.dir, base: pinned, head }, {
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });

    // The pin moved, nothing can read a gitlink, and the run says so rather than
    // reporting a tree where nothing happened.
    expect(result.changed.unread).toEqual(['deps/lib']);
    expect(result.notCompared.unreadBoth).toEqual(['deps/lib']);
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
    expect(result.gate.inconclusive.map((entry) => entry.code)).toContain('changed_files_not_analysed');
    // A submodule is not an `export-ignore` file, and the census gives its own cause.
    expect(result.census.gaps).toContainEqual(
      expect.objectContaining({ reason: 'submodule', examples: ['deps/lib'] }),
    );
  });

  it('refuses a name that is neither a commit nor a directory', async () => {
    const repo = makeRepo({ 'src/app.ts': 'export const a = 1;\n' });
    const head = repo.commit('base');
    const nowhere = join(tmpdir(), 'arniko-ci-there-is-no-such-dir');

    await expect(
      runOn({ repo: repo.dir, base: nowhere, head }, {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [], scanners: COMPLETED },
      }),
    ).rejects.toThrow(/is neither a commit nor a directory/);
  });

  it('writes the two directory sources into the summary', async () => {
    const before = makeDirectory({ 'src/app.ts': 'export const a = 1;\n' });
    const after = makeDirectory({ 'src/app.ts': 'export const a = 2;\n' });

    const result = await runOn(
      { repo: before, base: before, head: after, report: 'introduced' },
      {
        base: { findings: [], scanners: COMPLETED },
        head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      },
    );

    const summary = JSON.parse(renderCiSummary(result)) as {
      schema: string;
      report: string;
      base: { source: { kind: string; label: string; id: string } };
      head: { source: { kind: string; label: string } };
      notCompared: { added: number; removed: number };
    };

    expect(summary.schema).toBe('arniko.ci/2');
    expect(summary.report).toBe('introduced');
    expect(summary.base.source).toMatchObject({ kind: 'directory', label: before });
    expect(summary.base.source.id).toMatch(/^tree:[0-9a-f]{64}$/);
    expect(summary.head.source).toMatchObject({ kind: 'directory', label: after });
  });
});
