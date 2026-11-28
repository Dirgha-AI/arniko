/**
 * The SQL rule in the pack Arniko runs by default, on the shape a good codebase
 * produces.
 *
 * `rules/first-party` is what a default install has when no registry is named,
 * and it is bundled, so it works air-gapped. Its SQL rule was a same-function
 * taint match: a route that read the request and handed the value to a helper
 * that built the statement reported nothing, while the same two statements
 * inlined into one function reported. That is SAL-102, and the fixtures here are
 * the pair from it — `report`/`run` reads the request, `fetch` builds and
 * executes the statement — plus the closed-table negative those files carry.
 *
 * `tests/scanners/first-party-rules.test.ts` is the pack's own gate: every class
 * has one planted defect and one corrected file, in one function each. This file
 * is the other axis — the same weakness split across a call — which that corpus
 * cannot express, because a single-function fixture is exactly the shape that hid
 * the defect.
 *
 * Each case is measured against the pack as shipped. Three mutations were run by
 * hand against these files and each one is caught here:
 *
 *   - both `options` removed from the Python rule: the vulnerable file yields
 *     no finding (case 1);
 *   - `taint_assume_safe_indexes` removed, `taint_intrafile` kept: the
 *     closed-table negative yields a finding (case 1, third assertion);
 *   - both removed from the Java rule: the vulnerable file yields nothing;
 *   - both removed from the JavaScript rule: the negative yields a finding.
 *
 * Since SAL-147 the opengrep adapter also passes `--taint-intrafile
 * --enable-interfile` for every run, so through the product both layers ask for
 * the same analysis and this one is belt-and-braces. It is still load-bearing
 * here: the pack is cited by suites and run directly (`opengrep --config
 * rules/first-party/python.yml`), and a rule that needs a command-line flag to
 * see the shape it documents is a rule that reports nothing when read on its own.
 *
 * The fixtures are copied to a temporary directory before each scan because
 * opengrep's default ignore list skips anything under `tests/`, so a scan aimed
 * at the checkout reads nothing and passes for the wrong reason — the lesson
 * `tests/benchmark/rules.test.ts` records in its own header.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REPO = process.cwd();
const FIXTURES = join(REPO, 'tests', 'fixtures', 'first-party-rules');

const hasOpengrep = ((): boolean => {
  const run = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return run.status === 0;
})();

interface Case {
  /** Directory under the fixtures, and the pack file that covers its language. */
  fixture: string;
  pack: string;
  rule: string;
}

const CASES: Case[] = [
  { fixture: 'sql-injection-python', pack: 'python.yml', rule: 'arniko.sql-injection.python' },
  { fixture: 'sql-injection-javascript', pack: 'javascript.yml', rule: 'arniko.sql-injection.javascript' },
  { fixture: 'sql-injection-java', pack: 'java.yml', rule: 'arniko.sql-injection.java' },
  { fixture: 'sql-injection-go', pack: 'go.yml', rule: 'arniko.sql-injection.go' },
  { fixture: 'command-injection-go', pack: 'go.yml', rule: 'arniko.command-injection.go' },
  { fixture: 'sql-injection-ruby', pack: 'ruby.yml', rule: 'arniko.sql-injection.ruby' },
  { fixture: 'command-injection-ruby', pack: 'ruby.yml', rule: 'arniko.command-injection.ruby' },
  { fixture: 'path-traversal-ruby', pack: 'ruby.yml', rule: 'arniko.path-traversal.ruby' },
  { fixture: 'deserialization-ruby', pack: 'ruby.yml', rule: 'arniko.deserialization.ruby' },
  { fixture: 'sql-injection-php', pack: 'php.yml', rule: 'arniko.sql-injection.php' },
  { fixture: 'command-injection-php', pack: 'php.yml', rule: 'arniko.command-injection.php' },
  { fixture: 'path-traversal-php', pack: 'php.yml', rule: 'arniko.path-traversal.php' },
  { fixture: 'deserialization-php', pack: 'php.yml', rule: 'arniko.deserialization.php' },
  { fixture: 'sql-injection-csharp', pack: 'csharp.yml', rule: 'arniko.sql-injection.csharp' },
  { fixture: 'command-injection-csharp', pack: 'csharp.yml', rule: 'arniko.command-injection.csharp' },
  { fixture: 'path-traversal-csharp', pack: 'csharp.yml', rule: 'arniko.path-traversal.csharp' },
  { fixture: 'deserialization-csharp', pack: 'csharp.yml', rule: 'arniko.deserialization.csharp' },
  { fixture: 'weak-crypto-csharp', pack: 'csharp.yml', rule: 'arniko.weak-crypto.csharp' },
  { fixture: 'command-injection-swift', pack: 'swift.yml', rule: 'arniko.command-injection.swift' },
  { fixture: 'sql-injection-swift', pack: 'swift.yml', rule: 'arniko.sql-injection.swift' },
  { fixture: 'path-traversal-swift', pack: 'swift.yml', rule: 'arniko.path-traversal.swift' },
  { fixture: 'deserialization-swift', pack: 'swift.yml', rule: 'arniko.deserialization.swift' },
];

/** Every finding the pack produces under one fixture directory. */
function scan(pack: string, directory: string): Array<{ rule: string; file: string }> {
  const run = spawnSync(
    'opengrep',
    ['scan', '--config', join(REPO, 'rules', 'first-party', pack), '--json', '--quiet', '--disable-version-check', directory],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
  );
  // 0 is findings, 1 is no findings; anything else is the engine failing, and a
  // suite that read that as "clean" would be asserting nothing.
  if (run.status !== 0 && run.status !== 1) throw new Error(`opengrep exited ${run.status}: ${run.stderr}`);
  const parsed = JSON.parse(run.stdout) as {
    results?: Array<{ check_id: string; path: string }>;
    paths?: { scanned?: string[] };
  };
  if ((parsed.paths?.scanned ?? []).length === 0) throw new Error(`opengrep scanned nothing in ${directory}`);
  return (parsed.results ?? []).map((result) => ({ rule: result.check_id, file: result.path }));
}

describe.skipIf(!hasOpengrep)('the default pack follows a value across a call', () => {
  for (const { fixture, pack, rule } of CASES) {
    it(`reports ${fixture}'s split call, and neither its safe twin nor its closed table`, () => {
      const root = mkdtempSync(join(tmpdir(), 'arniko-first-party-'));
      try {
        cpSync(join(FIXTURES, fixture), root, { recursive: true });

        const vulnerable = scan(pack, join(root, 'vulnerable')).filter((finding) => finding.rule.endsWith(rule));
        expect(
          vulnerable,
          'the source in one function and the sink in another produced no finding'
        ).toHaveLength(1);

        for (const kind of ['safe', 'negative']) {
          const found = scan(pack, join(root, kind)).filter((finding) => finding.rule.endsWith(rule));
          expect(found, `${fixture}/${kind} was reported`).toEqual([]);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  }

  it('declares the taint options the fixtures depend on, in every pack that has a taint rule', () => {
    // Behaviour is the evidence above; this names the mechanism, so a revert
    // shows up as the sentence it is rather than as a detection regression that
    // looks like a tuning problem.
    const count = (text: string, pattern: RegExp): number => (text.match(pattern) ?? []).length;
    for (const pack of ['python.yml', 'javascript.yml', 'java.yml', 'go.yml', 'ruby.yml', 'php.yml', 'swift.yml']) {
      const text = readFileSync(join(REPO, 'rules', 'first-party', pack), 'utf8');
      expect(count(text, /mode: taint/g), `${pack} has no taint rule`).toBeGreaterThan(0);
      expect(count(text, /taint_intrafile: true/g), `${pack} has a taint rule without taint_intrafile`).toBe(
        count(text, /mode: taint/g)
      );
    }
  });
});
