/**
 * The verdict for each rule, and the cases that must not read as a pass.
 *
 * A finding count cannot tell "the rule stayed silent on the safe twin" from
 * "nothing read the safe twin", and the difference is the whole command. The
 * engine runner is injected here so each of those facts can be produced on its
 * own, without a binary and without waiting for one.
 */

import { describe, expect, it } from 'vitest';
import { chmodSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { EngineRun } from '../../src/rules/engine.js';
import { findPacks, testPacks } from '../../src/rules/verdict.js';
import { canDenyRead } from '../support/environment.js';
import { scratchTree } from './stub-engine.js';

// A 0o000 directory denies nothing to a process holding CAP_DAC_OVERRIDE, which
// is what a container's default capability set gives.
const denyRead = canDenyRead();
if (!denyRead.ok) console.warn(`[rules verdict] two cases skipped: ${denyRead.reason}`);

const TWO_RULES = `# pack: example
# version: 1.0.0
# fixture-name: class
rules:
  - id: example.path-traversal.python
    languages: [python]
    pattern: open($X)
  - id: example.weak-hash.python
    languages: [python]
    pattern: md5($X)
`;

/** A two-rule pack with a complete fixture triple for each rule. */
const FIXTURES: Record<string, string> = {
  'rules/fixtures/path-traversal/vulnerable/handler.py': 'open(request.args["f"])\n',
  'rules/fixtures/path-traversal/safe/handler.py': 'open(basename(x))\n',
  'rules/fixtures/path-traversal/negative/notes.py': '# describes a path traversal\n',
  'rules/fixtures/weak-hash/vulnerable/store.py': 'md5(password)\n',
  'rules/fixtures/weak-hash/safe/store.py': 'sha256(password)\n',
  'rules/fixtures/weak-hash/negative/comment.py': '# md5 was removed in 2021\n',
};

/** Every fixture file, as the engine would list them: relative to the tree. */
const ALL_SCANNED = Object.keys(FIXTURES).map((path) => path.replace('rules/fixtures/', ''));

function tree(files: Record<string, string> = FIXTURES, pack = TWO_RULES): string {
  return scratchTree({ 'rules/pack.yml': pack, ...files });
}

/** An engine run with the findings named by the caller and every file read. */
function ok(findings: Array<{ rule: string; file: string }> = [], scanned: string[] = ALL_SCANNED): EngineRun {
  return { status: 'ok', version: '2.0.0', findings, scanned, exitCode: 0 };
}

/** A runner that answers every pack with the same run. */
function runnerOf(run: EngineRun) {
  return async (): Promise<EngineRun> => run;
}

const PATH_TRAVERSAL = 'example.path-traversal.python';
const WEAK_HASH = 'example.weak-hash.python';

describe('a rule is passing only when the engine showed it', () => {
  it('passes a rule that fires on its own vulnerable file and nowhere else', async () => {
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' }])),
    });

    const traversal = report.packs[0]?.rules.find((rule) => rule.id === PATH_TRAVERSAL);
    expect(traversal?.state).toBe('pass');
    expect(traversal?.detail).toContain('none on its 1 safe file or 1 negative file');
    // The other rule never fired, so the pack as a whole fails.
    expect(report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH)?.state).toBe('never-fires');
  });

  it('reports a rule that fired nowhere, naming the file it had to report', async () => {
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' }])),
    });
    const weak = report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH);
    expect(weak?.state).toBe('never-fires');
    expect(weak?.detail).toContain('rules/fixtures/weak-hash/vulnerable/store.py');
  });

  it('reports a rule that fired on its own safe twin', async () => {
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(
        ok([
          { rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' },
          { rule: PATH_TRAVERSAL, file: 'path-traversal/safe/handler.py' },
        ])
      ),
    });
    const traversal = report.packs[0]?.rules.find((rule) => rule.id === PATH_TRAVERSAL);
    expect(traversal?.state).toBe('false-positive');
    expect(traversal?.detail).toContain('path-traversal/safe/handler.py');
  });

  it('fails a rule that fired on a neighbouring rule\'s safe twin', async () => {
    // The rule's own triple is clean; it widens onto the file next door. A
    // verdict that only compared a rule with its own fixtures would pass this.
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(
        ok([
          { rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' },
          { rule: PATH_TRAVERSAL, file: 'weak-hash/safe/store.py' },
          { rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' },
        ])
      ),
    });
    expect(report.packs[0]?.rules.find((rule) => rule.id === PATH_TRAVERSAL)?.state).toBe('false-positive');
    expect(report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH)?.state).toBe('pass');
  });

  it('refuses to pass a rule whose fixture the engine never read', async () => {
    // Every file the rule was meant to stay silent on is absent from the
    // report's `paths.scanned`: an unread file has the same finding count as a
    // clean one, and only one of them is evidence.
    const unread = ALL_SCANNED.filter((path) => !path.startsWith('weak-hash/safe/'));
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' }], unread)),
    });
    const weak = report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH);
    expect(weak?.state).toBe('not-read');
    expect(weak?.detail).toContain('did not read rules/fixtures/weak-hash/safe/store.py');
    expect(weak?.detail).toContain('its silence there is not an answer');
  });

  it('reports a rule with one fixture kind missing as untested, not as passing', async () => {
    const without = { ...FIXTURES };
    delete without['rules/fixtures/weak-hash/negative/comment.py'];
    const report = await testPacks({
      root: tree(without),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' }])),
    });
    const weak = report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH);
    expect(weak?.state).toBe('untested');
    expect(weak?.detail).toContain('no negative fixture');
  });
});

describe('a pack is covered by measurement, not by arithmetic', () => {
  it('reports zero coverage and a failed status when a pack declares no rules', async () => {
    const root = scratchTree({ 'rules/pack.yml': '# pack: empty\n# version: 1.0.0\nrules: []\n' });
    const report = await testPacks({
      root,
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok()),
    });
    expect(report.packs[0]?.coverage).toEqual({ rules: 0, passed: 0, percent: 0 });
    expect(report.status).toBe('failed');
    expect(report.packs[0]?.problems.join(' ')).toContain('declares an empty');
  });

  it('reports nothing tested when the engine did not run, and never a figure that reads as clean', async () => {
    const report = await testPacks({
      root: tree(),
      binary: '/nonexistent/opengrep',
      timeoutMs: 1000,
      runner: runnerOf({ status: 'not-run', reason: 'opengrep is not on PATH.' }),
    });
    expect(report.status).toBe('not-run');
    expect(report.totals.measured).toBe(false);
    expect(report.totals.passed).toBe(0);
    expect(report.packs[0]?.engine.status).toBe('not-run');
    expect(report.packs[0]?.rules.every((rule) => rule.state === 'unmeasured')).toBe(true);
  });

  it('counts coverage per pack from the rules that passed', async () => {
    const report = await testPacks({
      root: tree(),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' }])),
    });
    expect(report.packs[0]?.coverage).toEqual({ rules: 2, passed: 1, percent: 50 });
    expect(report.totals).toMatchObject({ packs: 1, rules: 2, passed: 1, percent: 50, measured: true });
    expect(report.status).toBe('failed');
  });
});

describe('what a pack cannot answer for is reported, not dropped', () => {
  it('fails a pack whose file declares no header, because no result can cite it', async () => {
    const root = tree(FIXTURES, TWO_RULES.replace('# pack: example\n', '').replace('# version: 1.0.0\n', ''));
    const report = await testPacks({
      root,
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(
        ok([
          { rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' },
          { rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' },
        ])
      ),
    });
    // No header means no pack, so nothing was tested. That is exit 2, not a
    // pass, and the message says which line to add.
    expect(report.status).toBe('not-run');
    expect(report.packs).toHaveLength(0);
    expect(report.problems.join(' ')).toContain('declares no pack id');
  });

  it('reports a rules file with no header, so it cannot look tested by being skipped', async () => {
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'rules/stray.yml': 'rules:\n  - id: stray.rule\n    pattern: eval($X)\n',
    });
    const found = findPacks(root);
    expect(found.packs).toHaveLength(1);
    expect(found.undeclared).toEqual([join(root, 'rules', 'stray.yml')]);

    const report = await testPacks({ root, binary: 'stub', timeoutMs: 1000, runner: runnerOf(ok()) });
    expect(report.problems.join(' ')).toContain('holds rules and declares no pack id');
    expect(report.status).toBe('failed');
  });

  it('reports a fixture directory that no rule claims', async () => {
    const report = await testPacks({
      root: tree({ ...FIXTURES, 'rules/fixtures/retired/vulnerable/a.py': 'x\n' }),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok()),
    });
    expect(report.packs[0]?.problems.join(' ')).toContain('tests no rule in this pack');
  });

  it('refuses to attribute a finding two rule ids both match', async () => {
    const ambiguous = `# pack: ambiguous
# version: 1.0.0
# fixture-name: class
rules:
  - id: example.hash.python
    languages: [python]
    pattern: md5($X)
  - id: hash.python
    languages: [python]
    pattern: sha1($X)
`;
    const root = scratchTree({
      'rules/pack.yml': ambiguous,
      'rules/fixtures/hash/vulnerable/a.py': 'md5(x)\n',
      'rules/fixtures/hash/safe/a.py': 'x\n',
      'rules/fixtures/hash/negative/b.py': 'x\n',
    });
    const report = await testPacks({
      root,
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: 'rules.example.hash.python', file: 'hash/vulnerable/a.py' }])),
    });
    expect(report.packs[0]?.problems.join(' ')).toContain("matches 'example.hash.python' and 'hash.python'");
    // The finding was dropped rather than filed against one of them, so the
    // rule that fired is `unmeasured`, not `never-fires`. The second rule names
    // `python/`, which this tree does not have.
    expect(report.packs[0]?.rules.map((rule) => rule.state)).toEqual(['unmeasured', 'untested']);
  });

  it('reports a finding that landed outside a fixture', async () => {
    const report = await testPacks({
      root: tree({ ...FIXTURES, 'rules/fixtures/path-traversal/loose.py': 'open(x)\n' }),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(
        ok([
          { rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' },
          { rule: PATH_TRAVERSAL, file: 'path-traversal/loose.py' },
          { rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' },
        ])
      ),
    });
    expect(report.packs[0]?.problems.join(' ')).toContain('which is not under vulnerable/, safe/ or negative/');
  });

  it('reports two packs whose rules name one fixture directory, and how to separate them', async () => {
    const root = scratchTree({
      'rules/one.yml': TWO_RULES.replace('# pack: example', '# pack: one'),
      'rules/two.yml': TWO_RULES.replace('# pack: example', '# pack: two'),
      ...FIXTURES,
    });
    const report = await testPacks({ root, binary: 'stub', timeoutMs: 1000, runner: runnerOf(ok()) });
    expect(report.problems.join(' ')).toContain('all read');
    expect(report.problems.join(' ')).toContain("give one pack '# fixtures: <dir>' or rename a rule");
    expect(report.status).toBe('failed');
  });

  it('does not call a rule unread because a note beside its fixtures was skipped', async () => {
    // `notes.md` sits in the rule's directory but outside vulnerable/, safe/ and
    // negative/, so it is not a fixture and the engine is not expected to read
    // it. Counting it would fail a pack for keeping a note.
    const withNote = { ...FIXTURES, 'rules/fixtures/weak-hash/README.md': '# how this rule was chosen\n' };
    const report = await testPacks({
      root: tree(withNote),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' }], ALL_SCANNED)),
    });
    expect(report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH)?.state).toBe('pass');
  });

  it('does not read a Kubernetes Role fixture as a pack missing its header', async () => {
    // A Role carries a top-level `rules:` key, so a shape test on that word
    // alone reports every YAML fixture in a pack of YAML rules as a pack.
    const root = scratchTree({
      'rules/pack.yml': `# pack: rbac
# version: 1.0.0
rules:
  - id: rbac.wildcard
    languages: [yaml]
    severity: WARNING
    message: A Role grants every verb.
    pattern: 'verbs: ["*"]'
`,
      'rules/fixtures/wildcard/vulnerable/role.yaml':
        'kind: Role\nrules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n',
      'rules/fixtures/wildcard/safe/role.yaml': 'kind: Role\nrules:\n  - resources: ["pods"]\n    verbs: ["get"]\n',
      'rules/fixtures/wildcard/negative/other.yaml': 'kind: Role\nrules:\n  - resources: ["pods"]\n    verbs: ["list"]\n',
    });
    expect(findPacks(root).undeclared).toEqual([]);

    const report = await testPacks({
      root,
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: 'rbac.wildcard', file: 'wildcard/vulnerable/role.yaml' }], [
        'wildcard/vulnerable/role.yaml',
        'wildcard/safe/role.yaml',
        'wildcard/negative/other.yaml',
      ])),
    });
    expect(report.problems).toEqual([]);
    expect(report.status).toBe('passed');
  });

  it('does not accuse a multi-document manifest, which holds a `rules:` key in one of them', async () => {
    // `deploy/operator/rbac.yaml` is a list of documents, one of which is a Role.
    // A single-document parse reports the whole file as broken.
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'deploy/rbac.yaml': 'kind: ServiceAccount\nmetadata: {name: a}\n---\nkind: Role\nrules:\n  - verbs: ["get"]\n',
    });
    expect(findPacks(root).problems).toEqual([]);
    expect(findPacks(root).undeclared).toEqual([]);
  });

  it('names a pack in another format instead of calling it a pack with no rules', async () => {
    // Arniko's IaC packs declare `# pack:` and hold `checks:`. Reading them as
    // engine packs reports nine hundred checks as a fault.
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'rules/iac.yml': '# pack: arniko-iac-kubernetes\n# version: 2.0.0\nchecks:\n  - id: ARNIKO_K8S_PRIVILEGED\n',
    });
    const found = findPacks(root);
    expect(found.packs.map((file) => file.endsWith('rules/pack.yml'))).toEqual([true]);
    expect(found.otherFormats).toEqual([{ file: join(root, 'rules', 'iac.yml'), format: 'checks' }]);

    const report = await testPacks({ root, binary: 'stub', timeoutMs: 1000, runner: runnerOf(ok()) });
    expect(report.notTested).toEqual([{ file: 'rules/iac.yml', format: 'checks' }]);
  });

  it('does not accuse a manifest of being a pack, because a Role is not a ruleset', async () => {
    // Outside a pack's fixtures too: the shape test is what excludes it, not
    // the fixture-root filter. A workflow job and a Role both carry `rules:`.
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'manifests/role.yaml': 'kind: Role\nrules:\n  - apiGroups: ["*"]\n    verbs: ["get"]\n',
    });
    expect(findPacks(root).undeclared).toEqual([]);
  });

  it('treats a ruleset inside a fixture tree as a fixture, not a pack', async () => {
    // A fixture may be a rule file: this one parses as rules and has no pack
    // header. Only the fixture-root filter keeps it from being reported.
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'rules/fixtures/weak-hash/negative/ruleset.yml':
        'rules:\n  - id: fixture.example\n    pattern: md5($X)\n    message: a fixture that happens to hold rules\n',
    });
    expect(findPacks(root).undeclared).toEqual([]);
  });

  it('reports a rules file that does not parse, instead of passing over it', async () => {
    // It mentions `rules:` and is not valid YAML. Skipping it would leave rules
    // out of the run while the summary read as coverage of the tree.
    const root = scratchTree({
      'rules/pack.yml': TWO_RULES,
      ...FIXTURES,
      'rules/broken.yml': 'rules:\n  - id: [unclosed\n    pattern: open($X)\n',
    });
    const found = findPacks(root);
    expect(found.problems.join(' ')).toContain('rules/broken.yml mentions rules and is not valid YAML');
    expect(found.problems.join(' ')).toContain('nothing in it was tested');
  });

  it.skipIf(!denyRead.ok)('reads a rule with an unopenable fixture directory as not-read, not as passing', async () => {
    // The pack fault names the directory, and the rule must not read `pass`:
    // the same fact as an unread file, and it reaches the same state.
    const root = tree(FIXTURES);
    const locked = join(root, 'rules/fixtures/weak-hash/vulnerable/private');
    mkdirSync(locked);
    writeFileSync(join(locked, 'inside.py'), 'md5(x)\n');
    chmodSync(locked, 0o000);
    try {
      const report = await testPacks({
        root,
        binary: 'stub',
        timeoutMs: 1000,
        runner: runnerOf(ok([{ rule: WEAK_HASH, file: 'weak-hash/vulnerable/store.py' }])),
      });
      const weak = report.packs[0]?.rules.find((rule) => rule.id === WEAK_HASH);
      expect(weak?.state).toBe('not-read');
      expect(weak?.detail).toContain('could not be opened');
      expect(report.packs[0]?.problems.join(' ')).toContain('could not be read');
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it.skipIf(!denyRead.ok)('reports a fixture directory it could not open, and still finishes', async () => {
    const root = tree(FIXTURES);
    const locked = join(root, 'rules/fixtures/weak-hash/private');
    mkdirSync(locked);
    writeFileSync(join(locked, 'secret.py'), 'md5(x)\n');
    chmodSync(locked, 0o000);
    try {
      const report = await testPacks({
        root,
        binary: 'stub',
        timeoutMs: 1000,
        runner: runnerOf(ok([{ rule: PATH_TRAVERSAL, file: 'path-traversal/vulnerable/handler.py' }])),
      });
      expect(report.packs[0]?.problems.join(' ')).toContain('could not be read');
      expect(report.status).toBe('failed');
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it('reports a rule file it could not read rather than leaving it out', async () => {
    const root = tree(FIXTURES);
    symlinkSync(join(root, 'rules', 'gone.yml'), join(root, 'rules', 'dangling.yml'));
    const found = findPacks(root);
    expect(found.problems.join(' ')).toContain('could not be read');
  });

  it('refuses to cover two rules that name one fixture directory', async () => {
    const sharing = `# pack: sharing
# version: 1.0.0
# fixture-name: class
rules:
  - id: sharing.alpha.python
    languages: [python]
    pattern: open($X)
  - id: other.alpha.python
    languages: [python]
    pattern: md5($X)
`;
    const root = scratchTree({
      'rules/pack.yml': sharing,
      'rules/fixtures/alpha/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/alpha/safe/a.py': 'x\n',
      'rules/fixtures/alpha/negative/b.py': 'x\n',
    });
    const report = await testPacks({
      root,
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok([{ rule: 'sharing.alpha.python', file: 'alpha/vulnerable/a.py' }])),
    });
    expect(report.packs[0]?.problems.join(' ')).toContain('all name their fixtures alpha/');
    expect(report.packs[0]?.rules.every((rule) => rule.state === 'untested')).toBe(true);
    expect(report.packs[0]?.coverage.percent).toBe(0);
  });

  it('names no pack when the directory holds none', async () => {
    const report = await testPacks({
      root: scratchTree({ 'README.md': '# nothing here\n' }),
      binary: 'stub',
      timeoutMs: 1000,
      runner: runnerOf(ok()),
    });
    expect(report.status).toBe('not-run');
    expect(report.problems.join(' ')).toContain('no rule pack under');
  });
});
