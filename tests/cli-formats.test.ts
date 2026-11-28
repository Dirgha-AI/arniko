/**
 * The output and gate flags as a user types them, through the shipped binary.
 *
 * The unit tests prove a format renders and a gate decides. These prove the flags
 * reach them: a `--format junit` that silently rendered a table, or a
 * `--fail-on-new` that ignored its baseline, would pass every unit test in this
 * repository and fail the customer's pipeline.
 *
 * `pnpm build` must run before this file, like `tests/cli.test.ts`: it spawns
 * `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'cli-smoke');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function runCli(args: string[], env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, 'scan', ...args], {
    cwd: fixture,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

/** A stand-in opengrep that reports one critical AWS key, so a run has a finding. */
function fakeOpenGrep(): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-formats-bin-'));
  const report = {
    version: '1.186.0',
    results: [
      {
        check_id: 'generic.secrets.security.detected-aws-access-key-id-value',
        path: 'src/config.ts',
        start: { line: 3, col: 12 },
        end: { line: 3, col: 32 },
        extra: {
          severity: 'ERROR',
          message: 'AWS Access Key ID detected',
          lines: "  awsKey: '[redacted]',",
          metadata: { cwe: 'CWE-798: Use of Hard-coded Credentials' },
        },
      },
    ],
  };
  const executable = join(directory, 'opengrep');
  writeFileSync(
    executable,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.186.0"; exit 0; fi
cat <<'JSON'
${JSON.stringify(report)}
JSON
exit 0
`,
  );
  chmodSync(executable, 0o755);
  return directory;
}

const bin = fakeOpenGrep();
const scanOnce = ['--tools', 'opengrep', '--no-graph', '--target', fixture];

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('--format reaches the renderer', () => {
  it('writes JUnit XML to stdout and nothing else', () => {
    // The fixture's finding is high severity, and the default threshold is
    // critical, so the run fails only when the threshold is lowered.
    const run = runCli([...scanOnce, '--format', 'junit', '--fail-on', 'high'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(1);
    expect(run.stdout.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(run.stdout).toContain('<failure type="');
    expect(run.stdout.trimEnd().endsWith('</testsuites>')).toBe(true);
    // The run's sentences stay on stderr so a redirect captures one document.
    expect(run.stderr).toContain('Coverage:');
    expect(run.stderr).toContain('Gate: failed');
  });

  it('writes a GitLab Code Quality array and a CSV with the same findings', () => {
    // Counted against the document rather than a number written here: two
    // formats disagreeing about how many findings a run has is the failure this
    // test exists for, and a hardcoded count would also freeze whatever the
    // scan path happens to produce. `main` currently reports this one fixture
    // finding twice, attributed to two rule packs (ARNI-86 report, defect 1).
    const json = runCli([...scanOnce, '--format', 'json'], { PATH: `${bin}:${process.env.PATH}` });
    const total = (JSON.parse(json.stdout) as { findings: unknown[] }).findings.length;
    expect(total).toBeGreaterThan(0);
    const gitlab = runCli([...scanOnce, '--format', 'gitlab'], { PATH: `${bin}:${process.env.PATH}` });
    const entries = JSON.parse(gitlab.stdout) as Array<{ fingerprint: string; severity: string }>;
    // The adapter runs once per rule source and the stand-in scanner answers
    // every source alike, so a run can report the same finding under two packs.
    // That duplication is `main`'s to fix (defect 1 in the ARNI-86 report); what
    // this test holds is that GitLab and the document count the same findings.
    expect(entries).toHaveLength(total);
    expect(entries[0]?.severity).toBe('major');

    const csv = runCli([...scanOnce, '--format', 'csv'], { PATH: `${bin}:${process.env.PATH}` });
    expect(csv.stdout.startsWith('state,severity,confidence,scanner,rule')).toBe(true);
    expect(csv.stdout).toContain(',false,,,,,');
  });

  it('writes GitHub annotations, one command per finding', () => {
    const run = runCli([...scanOnce, '--format', 'github'], { PATH: `${bin}:${process.env.PATH}` });
    const lines = run.stdout.trimEnd().split('\n');
    expect(lines[0]).toMatch(/^::error file=src\/config\.ts,line=3/);
    expect(lines.at(-1)).toMatch(/^::notice title=arniko::Coverage:/);
  });

  it('refuses an SBOM format on a scan, and names the command that writes one', () => {
    // `--format` serves two subcommands. Before this guard a scan asked for
    // spdx-json rendered a table, so a pipeline that wanted an SBOM got a report
    // it could not parse and an exit code of 0.
    const run = runCli([...scanOnce, '--format', 'spdx-json'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('arniko sbom --format spdx-json');
  });

  it('refuses a format Arniko does not write, instead of quietly rendering the table', () => {
    const run = runCli([...scanOnce, '--format', 'rdjson'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(2);
    expect(run.output).toContain('--format rdjson is not a format Arniko writes');
    expect(run.output).toContain('junit');
    // Nothing was scanned: a usage error must not look like a report.
    expect(run.stdout).not.toContain('STATE');
    expect(run.output).not.toContain('Starting scan');
  });
});

describe('baselines and gates', () => {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-baseline-'));
  const baselinePath = join(directory, 'accepted.json');

  it('writes a baseline from a run, with the reason and the date', () => {
    const run = runCli(
      [
        ...scanOnce,
        '--fail-on',
        'high',
        '--write-baseline',
        baselinePath,
        '--baseline-reason',
        'a test fixture key, not a live credential',
      ],
      { PATH: `${bin}:${process.env.PATH}` },
    );
    expect(run.status).toBe(1);
    const written = JSON.parse(readFileSync(baselinePath, 'utf8')) as {
      schema: string;
      entries: Array<{ reason: string; acceptedAt: string; scanner: string; title: string }>;
    };
    expect(written.schema).toBe('arniko.baseline/1');
    expect(written.entries.length).toBeGreaterThanOrEqual(1);
    expect(written.entries[0]?.reason).toBe('a test fixture key, not a live credential');
    expect(written.entries[0]?.scanner).toBe('opengrep');
    expect(Number.isNaN(Date.parse(written.entries[0]?.acceptedAt ?? ''))).toBe(false);
  });

  it('passes the gate on the next run, and says the finding was excluded', () => {
    const run = runCli([...scanOnce, '--baseline', baselinePath, '--fail-on', 'none'], {
      PATH: `${bin}:${process.env.PATH}`,
    });
    expect(run.status).toBe(0);
    // The table carries the coverage line on stdout, so the exclusion is read
    // where a person reading the table would see it.
    // Every mechanism is named with its own count; the run's own baseline is the
    // one that did the excluding here.
    expect(run.output).toMatch(/Excluded from the actionable set: \d+ accepted by a baseline \(/);
    expect(run.output).toContain('Gate: passed');
  });

  it('still fails a run with no baseline, so the exclusion is what passed it', () => {
    const run = runCli([...scanOnce, '--fail-on', 'high'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(1);
    expect(run.output).toContain('Gate: failed');
  });

  it('fails on a new finding under --fail-on-new even with an empty baseline', () => {
    const empty = join(directory, 'empty.json');
    writeFileSync(empty, JSON.stringify({ schema: 'arniko.baseline/1', entries: [] }));
    const run = runCli([...scanOnce, '--baseline', empty, '--fail-on-new'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(1);
    // No rule matched, so nothing is excluded and the new finding fails the run.
    expect(run.output).toContain('Gate: failed');
    expect(run.output).toContain('not excluded by a baseline or a VEX document');
  });

  it('refuses --fail-on-new without a baseline, and --write-baseline without a reason', () => {
    const withoutBaseline = runCli([...scanOnce, '--fail-on-new'], { PATH: `${bin}:${process.env.PATH}` });
    expect(withoutBaseline.status).toBe(2);
    expect(withoutBaseline.output).toContain('--fail-on-new needs --baseline');

    const withoutReason = runCli([...scanOnce, '--write-baseline', join(directory, 'x.json')], {
      PATH: `${bin}:${process.env.PATH}`,
    });
    expect(withoutReason.status).toBe(2);
    expect(withoutReason.output).toContain('--write-baseline needs --baseline-reason');
  });

  it('refuses --fail-on with no value, instead of gating on a default', () => {
    // An empty shell variable expands to nothing. Defaulting there would gate on
    // whatever the default threshold is and let the pipeline read exit 0.
    const run = runCli(['--tools', 'opengrep', '--no-graph', '--target', fixture, '--fail-on'], {
      PATH: `${bin}:${process.env.PATH}`,
    });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('--fail-on needs a value');
  });

  it('says the gate was not judged when the scan did not complete', () => {
    // A failed run has no finding set to decide about. Reporting "passed" beside
    // exit 1 is the contradiction a reader acts on wrongly, and reporting
    // nothing at all leaves the last thing on screen unresolved.
    const run = runCli([...scanOnce], {
      PATH: `${bin}:${process.env.PATH}`,
      ARNIKO_POLICY_RULES: join(directory, 'no-such-rules.json'),
    });
    expect(run.status).toBe(1);
    expect(run.output).toContain('Scan failed');
    expect(run.stderr).toContain('Gate: not judged');
    expect(run.stderr).not.toContain('Gate: passed');
    expect(run.stderr).not.toContain('Gate: failed');
  });

  it('refuses a baseline file it cannot use, with exit 2 rather than a report', () => {
    const broken = join(directory, 'broken.json');
    writeFileSync(broken, '{"schema":"wrong","entries":[]}');
    const run = runCli([...scanOnce, '--baseline', broken], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('cannot be used');
    expect(run.stderr).toContain('schema');
  });
});

describe('inline comments', () => {
  it('honours a comment, and --no-inline turns it off', () => {
    // The fixture's source gets a directive for the line the stand-in scanner
    // reports, so the only difference between the two runs is the flag.
    const original = readFileSync(join(fixture, 'src', 'config.ts'), 'utf8').split('\n');
    // Line 3 is the line the stand-in scanner reports, so the directive goes
    // there and `arniko:ignore` covers the line it sits on.
    const withDirective = [
      ...original.slice(0, 2),
      'export const CONFIG = {}; // arniko:ignore -- the fixture key is not a credential',
      ...original.slice(3),
    ].join('\n');

    const target = mkdtempSync(join(tmpdir(), 'arniko-inline-target-'));
    mkdirSync(join(target, 'src'), { recursive: true });
    writeFileSync(join(target, 'src', 'config.ts'), withDirective);
    writeFileSync(join(target, 'package.json'), JSON.stringify({ name: 'inline-fixture', version: '1.0.0' }));

    const honoured = runCli(
      ['--tools', 'opengrep', '--no-graph', '--target', target, '--format', 'json', '--fail-on', 'high'],
      { PATH: `${bin}:${process.env.PATH}` },
    );
    const document = JSON.parse(honoured.stdout) as {
      suppressions: { inline: number };
      findings: Array<{ suppression: { kind: string; reason: string } | null }>;
    };
    expect(document.suppressions.inline).toBeGreaterThan(0);
    expect(document.findings.every((finding) => finding.suppression?.kind === 'inline')).toBe(true);
    expect(honoured.status).toBe(0);

    const ignored = runCli(
      ['--tools', 'opengrep', '--no-graph', '--target', target, '--format', 'json', '--fail-on', 'high', '--no-inline'],
      { PATH: `${bin}:${process.env.PATH}` },
    );
    const unsuppressed = JSON.parse(ignored.stdout) as { suppressions: { total: number } };
    expect(unsuppressed.suppressions.total).toBe(0);
    // The finding the comment covered is actionable again, so the gate trips.
    expect(ignored.status).toBe(1);
  });
});

describe('VEX', () => {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-vex-'));
  const vexPath = join(directory, 'ours.vex.json');

  it('writes an OpenVEX document for the findings this run reports', () => {
    const run = runCli(
      [...scanOnce, '--fail-on', 'high', '--emit-vex', vexPath, '--vex-product', 'pkg:npm/cli-smoke@1.0.0'],
      { PATH: `${bin}:${process.env.PATH}` },
    );
    expect(run.status).toBe(1);
    const vex = JSON.parse(readFileSync(vexPath, 'utf8')) as {
      '@context': string;
      statements: Array<{ status: string; products: unknown[] }>;
    };
    expect(vex['@context']).toContain('openvex.dev');
    expect(vex.statements.length).toBeGreaterThanOrEqual(1);
    expect(vex.statements[0]?.products).toEqual([{ identifiers: { purl: 'pkg:npm/cli-smoke@1.0.0' } }]);
    expect(run.output).toContain('VEX written to');

    // The document Arniko wrote is one Arniko reads: no extra flag, and the
    // finding it calls affected passes the gate on the next run only when it is
    // refuted, so the round trip is exercised rather than assumed.
    const refuted = join(directory, 'refuted.vex.json');
    const own = JSON.parse(readFileSync(vexPath, 'utf8')) as { statements: Array<{ vulnerability: { name: string } }> };
    const name = own.statements[0]?.vulnerability.name ?? 'CWE-798';
    writeFileSync(
      refuted,
      JSON.stringify({
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': 'https://arniko.dev/vex/round-trip',
        author: 'arniko',
        timestamp: '2026-11-24T00:00:00.000Z',
        version: 1,
        statements: [
          {
            vulnerability: { name },
            products: [{ identifiers: { purl: 'pkg:npm/cli-smoke@1.0.0' } }],
            status: 'not_affected',
            justification: 'vulnerable_code_not_in_execute_path',
          },
        ],
      }),
    );
    const readBack = runCli([...scanOnce, '--vex', refuted, '--fail-on', 'high'], { PATH: `${bin}:${process.env.PATH}` });
    expect(readBack.status).toBe(0);
    expect(readBack.output).toContain('by a VEX document');
  });

  it('reads back a VEX document that refutes the finding and passes the gate', () => {
    const refuting = join(directory, 'supplier.vex.json');
    writeFileSync(
      refuting,
      JSON.stringify({
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': 'https://supplier.example/vex/fixture.json',
        author: 'supplier.example',
        timestamp: '2026-11-10T00:00:00.000Z',
        version: 1,
        statements: [
          {
            vulnerability: { name: 'CWE-798' },
            status: 'not_affected',
            justification: 'vulnerable_code_not_in_execute_path',
            impact_statement: 'the key is a documented test fixture',
          },
        ],
      }),
    );
    const run = runCli([...scanOnce, '--vex', refuting, '--fail-on', 'high'], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(0);
    expect(run.output).toContain('by a VEX document');
    expect(run.output).toContain('Gate: passed');
  });

  it('refuses a VEX file it cannot read, with exit 2', () => {
    const broken = join(directory, 'broken.vex.json');
    writeFileSync(broken, '{"csaf_version":"2.0","document":{},"vulnerabilities":[]}');
    const run = runCli([...scanOnce, '--vex', broken], { PATH: `${bin}:${process.env.PATH}` });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('CSAF 2.0 advisory');
  });
});
