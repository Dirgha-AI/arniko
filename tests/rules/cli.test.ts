/**
 * `arniko rules test` as a command: what it prints, and the exit code that says
 * whether anything was tested.
 *
 * The exit code carries the distinction the whole command rests on: 0 every
 * rule passed, 1 a rule or pack failed, 2 nothing was measured. A command that
 * returned 0 because it never ran would be the defect it exists to catch, so
 * each of those three is asserted against a stub engine that produces it.
 *
 * The last block runs the real Opengrep over a pack written for it, including
 * the control that flips one fixture and expects the failure.
 */

import { describe, expect, it, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { handleRulesCommand } from '../../src/rules/cli.js';
import { testPacks } from '../../src/rules/verdict.js';
import { scratchTree, stubEngine } from './stub-engine.js';

const RULE_ID = 'example.path-traversal.python';

const PACK = `# pack: example
# version: 1.0.0
# fixture-name: class
rules:
  - id: ${RULE_ID}
    languages: [python]
    severity: ERROR
    message: A request value reaches open().
    pattern: open($X)
`;

const FIXTURES: Record<string, string> = {
  'rules/fixtures/path-traversal/vulnerable/handler.py': 'open(request.args["f"])\n',
  'rules/fixtures/path-traversal/safe/handler.py': 'open(open(basename(x)))\n',
  'rules/fixtures/path-traversal/negative/notes.py': '# describes a path traversal\n',
};

function pack(fixtures: Record<string, string> = FIXTURES): string {
  return scratchTree({ 'rules/pack.yml': PACK, ...fixtures });
}

/** Runs the command and returns its exit code with stdout and stderr captured. */
async function run(argv: string[]): Promise<{ code: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const log = vi.spyOn(console, 'log').mockImplementation((line: string) => out.push(String(line)));
  const error = vi.spyOn(console, 'error').mockImplementation((line: string) => err.push(String(line)));
  try {
    const code = await handleRulesCommand(argv);
    return { code, out: out.join('\n'), err: err.join('\n') };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

describe('the exit code says whether anything was tested', () => {
  it('exits 0 when every rule fired where it should and nowhere else', async () => {
    const { bin } = stubEngine({ rule: RULE_ID });
    const { code, out } = await run(['test', pack(), '--engine', bin]);
    expect(code).toBe(0);
    expect(out).toContain('1 of 1 rules passed across 1 pack');
    expect(out).toContain('Coverage 100.0%');
  });

  it('exits 1 when a rule fired nowhere, and names the rule', async () => {
    const { bin } = stubEngine({ rule: RULE_ID, fireOn: 'none' });
    const { code, out } = await run(['test', pack(), '--engine', bin]);
    expect(code).toBe(1);
    expect(out).toContain(RULE_ID);
    expect(out).toContain('never-fires');
    expect(out).toContain('rules/fixtures/path-traversal/vulnerable/handler.py');
  });

  it('exits 1 when a rule fires on its safe twin', async () => {
    const { bin } = stubEngine({ rule: RULE_ID, fireOn: 'all' });
    const { code, out } = await run(['test', pack(), '--engine', bin]);
    expect(code).toBe(1);
    expect(out).toContain('false-positive');
    expect(out).toContain('path-traversal/safe/handler.py');
  });

  it('exits 2 and prints no coverage when the engine is not installed', async () => {
    const { code, out, err } = await run(['test', pack(), '--engine', '/nonexistent/opengrep']);
    expect(code).toBe(2);
    expect(out).toContain('No rule was tested');
    expect(out).not.toContain('Coverage');
    expect(err).toBe('');
  });

  it('exits 2 when there is no pack to test', async () => {
    const { code, out } = await run(['test', scratchTree({ 'README.md': '# nothing\n' }), '--engine', 'opengrep']);
    expect(code).toBe(2);
    expect(out).toContain('no rule pack under');
  });

  it('exits 1 when a pack declares no rules, because a zero of zero is not full coverage', async () => {
    const root = scratchTree({ 'rules/pack.yml': '# pack: empty\n# version: 1.0.0\nrules: []\n' });
    const { bin } = stubEngine({});
    const { code, out } = await run(['test', root, '--engine', bin]);
    expect(code).toBe(1);
    // Not "0 of 0 passed, 100.0%": a pack with no rules has no coverage, and the
    // command must say the run measured nothing rather than a full percentage.
    expect(out).not.toContain('100.0%');
    expect(out).toContain('No rule was tested');
    expect(out).toContain('declares an empty');
  });
});

describe('the command a pipeline reads', () => {
  it('writes one JSON document with the status, the packs and the totals', async () => {
    const { bin } = stubEngine({ rule: RULE_ID });
    const { code, out } = await run(['test', pack(), '--engine', bin, '--format', 'json']);
    expect(code).toBe(0);
    const report = JSON.parse(out) as { status: string; totals: { rules: number; passed: number }; packs: unknown[] };
    expect(report.status).toBe('passed');
    expect(report.totals).toEqual(expect.objectContaining({ rules: 1, passed: 1 }));
    expect(report.packs).toHaveLength(1);
  });

  it('tests only the pack named on the command line', async () => {
    const root = scratchTree({
      'rules/one.yml': PACK.replace('example', 'one'),
      'rules/two.yml': PACK.replace('example', 'two'),
      ...FIXTURES,
    });
    const { bin } = stubEngine({ rule: RULE_ID });
    const { code, out } = await run(['test', join(root, 'rules', 'one.yml'), '--engine', bin, '--format', 'json']);
    const report = JSON.parse(out) as { packs: Array<{ id: string }>; status: string };
    expect(report.packs.map((entry) => entry.id)).toEqual(['one']);
    // `two` is never mentioned, and its absence from the report is the assertion.
    expect(code).toBe(0);
  });

  it('refuses a --format it cannot write', async () => {
    const { code, err } = await run(['test', pack(), '--format', 'sarif']);
    expect(code).toBe(2);
    expect(err).toContain("--format must be 'table' or 'json'");
  });

  it('shows its own help when given no subcommand, and refuses one it does not have', async () => {
    const help = await run([]);
    expect(help.code).toBe(0);
    expect(help.out).toContain('arniko rules test');

    const unknown = await run(['lint']);
    expect(unknown.code).toBe(2);
    expect(unknown.err).toContain("The commands are 'test' and 'validate'");
  });
});

// The version this host's binary prints, so the check is that the engine's
// version reaches the report, not that CI happens to pin one release.
const OPENGREP_VERSION = ((): string | null => {
  try {
    const printed = execFileSync('opengrep', ['--version'], { encoding: 'utf8' }).trim().split('\n')[0]?.trim();
    return printed ? printed : null;
  } catch {
    return null;
  }
})();
const HAS_OPENGREP = OPENGREP_VERSION !== null;

describe.skipIf(!HAS_OPENGREP)('the real engine over a pack written for it', () => {
  // A taint rule, because a bare `open($X)` pattern is a grep: it fires on a
  // hardcoded path as readily as on a request value, and no fixture could tell
  // the two apart.
  const TAINT_PACK = `# pack: example
# version: 1.0.0
# fixture-name: class
rules:
  - id: ${RULE_ID}
    languages: [python]
    mode: taint
    severity: ERROR
    message: A request value reaches open() without being reduced to a file name.
    metadata: {cwe: CWE-22, category: security}
    pattern-sources:
      - pattern: $REQ.args[...]
    pattern-sinks:
      - pattern: open($PATH, ...)
    pattern-sanitizers:
      - pattern: os.path.basename(...)
`;

  const fixtures = (safeBody: string): Record<string, string> => ({
    'rules/pack.yml': TAINT_PACK,
    'rules/fixtures/path-traversal/vulnerable/handler.py':
      'import os\ndef read(request):\n    name = request.args["f"]\n    return open(os.path.join("/data", name))\n',
    'rules/fixtures/path-traversal/safe/handler.py':
      `import os\ndef read(request):\n    name = request.args["f"]\n    return ${safeBody}\n`,
    'rules/fixtures/path-traversal/negative/notes.py': 'import os\ndef read():\n    return open("/docs/path-traversal.md")\n',
  });

  it('passes a rule that reports the vulnerable file and neither of the others', async () => {
    const report = await testPacks({
      root: scratchTree(fixtures('open(os.path.join("/data", os.path.basename(name)))')),
      binary: 'opengrep',
      timeoutMs: 120_000,
    });
    expect(report.problems).toEqual([]);
    expect(report.packs[0]?.engine.status).toBe('ok');
    expect(report.packs[0]?.rules).toEqual([expect.objectContaining({ id: RULE_ID, state: 'pass' })]);
    expect(report.status).toBe('passed');
    expect(report.engine.version).toBe(OPENGREP_VERSION);
  }, 180_000);

  it('says which rules were not measured when one pack cannot be run', async () => {
    // A rejected rule is not a rule that fired nowhere. The pack that ran is
    // measured and passes; the pack the engine refused is `unmeasured`, and the
    // summary has to say so instead of folding it into the coverage figure.
    const root = scratchTree({
      ...fixtures('open(os.path.join("/data", os.path.basename(name)))'),
      'rules/pack.yml': fixtures('open(os.path.join("/data", os.path.basename(name)))')['rules/pack.yml'] as string,
      'rules/broken.yml': `# pack: broken
# version: 1.0.0
# fixture-name: class
rules:
  - id: broken.no-pattern.python
    languages: [python]
    severity: ERROR
    message: This rule has no pattern, so the engine rejects the file.
`,
      'rules/fixtures/no-pattern/vulnerable/a.py': 'x = 1\n',
      'rules/fixtures/no-pattern/safe/a.py': 'x = 1\n',
      'rules/fixtures/no-pattern/negative/b.py': 'x = 1\n',
    });
    const { code, out } = await run(['test', root, '--engine', 'opengrep']);
    expect(code).toBe(1);
    expect(out).toContain('1 rule was not measured');
    expect(out).toContain('rejected the pack');
    const json = await run(['test', root, '--engine', 'opengrep', '--format', 'json']);
    const report = JSON.parse(json.out) as { status: string; totals: { measured: boolean; unmeasured: number } };
    expect(report.totals).toMatchObject({ measured: true, unmeasured: 1 });
    expect(report.status).toBe('failed');
  }, 180_000);

  it('fails the same pack when the safe twin carries the weakness, which is the control', async () => {
    // Same rule, same three files, one line moved from the vulnerable file into
    // the safe one. A harness that always passed could not tell these apart.
    const report = await testPacks({
      root: scratchTree(fixtures('open(os.path.join("/data", name))')),
      binary: 'opengrep',
      timeoutMs: 120_000,
    });
    expect(report.packs[0]?.rules[0]?.state).toBe('false-positive');
    expect(report.packs[0]?.rules[0]?.detail).toContain('safe/handler.py');
    expect(report.status).toBe('failed');
  }, 180_000);
});
