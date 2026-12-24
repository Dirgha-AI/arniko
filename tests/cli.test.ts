/**
 * The CLI as a user runs it: the built binary, spawned as a child process,
 * against a fixture repository on disk.
 *
 * The other suites exercise the orchestrator and the adapters directly, which
 * is why two wiring bugs reached main with 300 tests passing: nothing invoked
 * `dist/cli.js` with the arguments a user types. These assertions read the exit
 * code, stdout and stderr of that process, so a shadowed binding that crashes
 * `--all`, or a failed scan that reports a clean result, fails here.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`, not the
 * TypeScript source, because the compiled binary is what ships.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { scanners } from '../src/scanners/index.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'cli-smoke');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  /** Both streams: a user sees the summary and the progress on one terminal. */
  output: string;
}

/**
 * Run the built CLI. `env` overrides the environment per call: an empty `PATH`
 * is how a test proves what the CLI says when none of the external scanner
 * binaries are installed, without depending on what the runner happens to have.
 */
function runCli(args: string[], env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, 'scan', ...args], {
    cwd: fixture,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: {
      ...process.env,
      // A scan must not reach for a database or a log sink the test did not ask for.
      ARNIKO_DATABASE_URL: '',
      DATABASE_URL: '',
      ARNIKO_LOG_LEVEL: 'error',
      ...env,
    },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

/** Put a stand-in scanner on PATH, so a test can assert a completed scan without the real tool. */
function fakeOpenGrepReportingAwsKey(): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-cli-bin-'));
  const report = {
    version: '2.0.0',
    results: [
      {
        check_id: 'generic.secrets.security.detected-aws-access-key-id-value',
        path: 'src/config.ts',
        start: { line: 3, col: 12 },
        end: { line: 3, col: 32 },
        extra: {
          severity: 'ERROR',
          message: 'AWS Access Key ID detected',
          lines: "  awsKey: 'AKIA" + "IOSFODNN7EXAMPLE',",
          metadata: { cwe: 'CWE-798: Use of Hard-coded Credentials' },
        },
      },
    ],
  };
  const executable = join(directory, 'opengrep');
  writeFileSync(
    executable,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
cat <<'JSON'
${JSON.stringify(report)}
JSON
exit 0
`
  );
  chmodSync(executable, 0o755);
  return directory;
}

/** Put a clean stand-in opengrep on PATH: the scan completes and finds nothing. */
function fakeOpenGrepClean(): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-cli-clean-bin-'));
  const executable = join(directory, 'opengrep');
  writeFileSync(
    executable,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
printf '%s' '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":["src/config.ts"]}}'
exit 0
`
  );
  chmodSync(executable, 0o755);
  return directory;
}

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('arniko scan, as a user runs it', () => {
  it('runs every registered scanner for --all instead of crashing on the import it shadows', () => {
    const run = runCli(['--target', fixture, '--all']);

    expect(run.output).not.toMatch(/Cannot access 'scanners' before initialization/);
    expect(run.stderr).not.toMatch(/\bTypeError\b|\bReferenceError\b/);

    // The count comes from the registry the --all branch reads, so a zero or a
    // missing line means that read did not happen. 26 adapters are registered,
    // minus the one whose licence needs a condition only the operator can
    // confirm — and that exclusion is stated rather than left to be noticed.
    const selected = /Running all (\d+) scanners/.exec(run.stdout);
    expect(selected, `no scanner selection in stdout:\n${run.stdout}`).not.toBeNull();
    expect(Number(selected?.[1])).toBeGreaterThan(10);
    expect(Number(selected?.[1])).toBe(Object.keys(scanners).length - 1);
    expect(run.output).toMatch(/Not scanned by --all: codeql/);
    expect(run.output).not.toMatch(/^codeql\s+\|/m);

    // Every selected scanner reports an outcome, which is the table the CLI
    // prints before anything else it has to say about the run.
    expect(run.stdout).toMatch(/SCANNER\s+\|\s+STATUS\s+\|\s+DURATION\s+\|\s+FINDINGS/);
    expect(run.stdout).toMatch(/\bopengrep\b/);
    expect(run.stdout).toMatch(/\bbetterleaks\b/);
  });

  it('honours a named opt-in scanner alongside --all', () => {
    // The exclusion hint says to name the scanner with --tools, so that command
    // has to work: naming an opt-in scanner adds it to --all rather than being
    // dropped. `tests/cost/cli-cost.test.ts` asserts the preview prices the same
    // set, through the same `allScannableTools` definition.
    const withCodeql = runCli(['--target', fixture, '--all', '--tools', 'codeql']);
    const selected = /Running all (\d+) scanners/.exec(withCodeql.stdout);
    expect(Number(selected?.[1])).toBe(Object.keys(scanners).length);
    expect(withCodeql.output).not.toMatch(/Not scanned by --all/);

  });

  it('exits nonzero with no clean-result wording when the requested scanners are not installed', () => {
    // An empty PATH is the honest way to say "no scanner binary exists here".
    const run = runCli(['--target', fixture, '--tools', 'betterleaks,opengrep'], { PATH: '' });

    // No scanner completed: inconclusive (2), with the named reason kept.
    expect(run.status).toBe(2);
    expect(run.output).toMatch(/CLI not found/);
    expect(run.output).toMatch(/Scan did not run/);

    // The two ways the old output claimed a clean scan of a scan that never ran.
    expect(run.output).not.toMatch(/No findings detected/i);
    expect(run.output).not.toMatch(/Scan complete/i);
    expect(run.stdout).not.toMatch(/SEVERITY/);
  });

  it('prints the coverage line on the table surface when no scanner completed', () => {
    // The table surface prints no findings table for a run that checked
    // nothing, so the coverage sentence is the only summary of what did not
    // run. It used to be printed on the machine formats only.
    const run = runCli(['--target', fixture, '--tools', 'betterleaks,opengrep'], { PATH: '' });

    expect(run.status).toBe(2);
    expect(run.stdout).toContain(
      'Coverage: 0 of 2 scanners completed; 2 did not run to completion: betterleaks (skipped, binary missing), opengrep (skipped, binary missing).'
    );
    expect(run.stdout).toMatch(/Scan did not run: no scanner completed a scan:/);
    expect(run.stdout).not.toMatch(/STATE\s+\|\s+SEVERITY/);
  });

  it('prints the coverage line once on the text surface and does not claim no findings when nothing completed', () => {
    // The text report carries the coverage line inside its own body, so the
    // CLI must not print it a second time; and a run where no scanner
    // completed must not say "Findings: none".
    const run = runCli(['--target', fixture, '--tools', 'betterleaks,opengrep', '--format', 'text'], {
      PATH: '',
    });

    expect(run.status).toBe(2);
    const coverageLines = run.stdout.split('\n').filter((line) => line.startsWith('Coverage: '));
    expect(coverageLines).toHaveLength(1);
    expect(coverageLines[0]).toContain('Coverage: 0 of 2 scanners completed; 2 did not run to completion:');
    expect(run.stdout).toContain('Findings: not reported — no scanner completed a scan.');
    expect(run.stdout).not.toContain('Findings: none outside the exclusions below.');
    expect(run.stdout).not.toMatch(/No findings detected/i);
  });

  it('keeps the findings of a scan that failed after its scanners ran', () => {
    // A rules file that does not parse fails the scan after the findings exist.
    // They were collected by a scanner that ran, so they are reported, and the
    // summary says the scan failed rather than that it did not run.
    const binDirectory = fakeOpenGrepReportingAwsKey();
    const run = runCli(['--target', fixture, '--tools', 'opengrep'], {
      PATH: `${binDirectory}:${process.env['PATH'] ?? ''}`,
      ARNIKO_POLICY_RULES: join(tmpdir(), 'arniko-no-such-rules.json'),
    });

    expect(run.status).toBe(1);
    expect(run.output).toMatch(/Scan failed: .*were not applied/);
    expect(run.output).not.toMatch(/Scan did not run/);
    // The finding the scanner reported is still on screen: the table's rows are
    // the evidence that this run looked at the target.
    expect(run.stdout).toMatch(/STATE\s+\|\s+SEVERITY\s+\|\s+CONFIDENCE/);
    expect(run.stdout).toMatch(/src\/config\.ts/);
    expect(run.stdout).not.toMatch(/No findings/);
  });

  it('writes only a JSON document to stdout for --format json, and marks a failed scan failed', () => {
    const run = runCli(['--target', fixture, '--tools', 'betterleaks,opengrep', '--format', 'json'], {
      PATH: '',
    });

    // Parsing the whole stream is the assertion: a banner or progress line on
    // stdout would make this throw, and that is what a caller piping to jq gets.
    const document = JSON.parse(run.stdout) as {
      scan: { status: string; error: string | null };
      coverage: { completed: number; requested: number };
      scanners: Array<{ id: string; status: string }>;
      findings: unknown[];
    };
    // The document states the failure and the coverage that explains it, so no
    // reader can mistake it for a clean run.
    expect(document.scan.status).toBe('failed');
    expect(String(document.scan.error)).toMatch(/no scanner completed a scan/);
    expect(document.coverage.completed).toBe(0);
    expect(document.coverage.requested).toBe(2);
    expect(document.scanners.map((scanner) => scanner.status)).toEqual(['skipped', 'skipped']);
    expect(document.findings).toEqual([]);
    // And the human summary beside it says so in words, with no clean claim.
    expect(run.stderr).toMatch(/Scan did not run/);
    expect(run.stderr).not.toMatch(/No findings/);
    expect(run.status).toBe(2);
  });

  it('reports the findings of a completed scan on stdout as JSON', () => {
    const binDirectory = fakeOpenGrepReportingAwsKey();
    const run = runCli(['--target', fixture, '--tools', 'opengrep', '--format', 'json'], {
      PATH: `${binDirectory}:${process.env['PATH'] ?? ''}`,
    });

    const document = JSON.parse(run.stdout) as {
      scan: { status: string };
      findings: Array<{ location: { file: string } | null; title: string }>;
    };
    expect(document.scan.status).toBe('completed');
    expect(document.findings.length).toBeGreaterThan(0);
    expect(document.findings[0]?.location?.file).toBe('src/config.ts');
    // The sole finding is `unknown` at high severity: below the default
    // critical gate, so it does not trip it — but a run whose every finding
    // is unknown decided nothing, which is inconclusive (2), not a pass.
    expect(run.status).toBe(2);
  });

  it('exits 2 (inconclusive) when a requested scanner did not complete, even though the scan found nothing', () => {
    // opengrep completes clean; betterleaks is not on this PATH at all. Before
    // the exit-code contract this run exited 0: a clean table over a scanner
    // that never looked. Partial coverage is inconclusive, not a pass.
    const binDirectory = fakeOpenGrepClean();
    const run = runCli(['--target', fixture, '--tools', 'opengrep,betterleaks', '--no-graph'], {
      PATH: binDirectory,
    });

    expect(run.status).toBe(2);
    expect(run.output).toMatch(/1 scanner\(s\) skipped and did not check anything: betterleaks/);
    expect(run.stderr).toContain(
      'Gate: not judged. The scan is inconclusive: some requested scanners did not complete.'
    );
    expect(run.stderr).not.toContain('Gate: passed');
  });

  it('exits 2 (inconclusive) when --prove was requested but the proof layer is unavailable', () => {
    // The same clean scan without --prove passes (0); asking for proofs with
    // the graph off asks for a layer that cannot run, so the run is
    // inconclusive rather than a pass the proof never earned.
    const binDirectory = fakeOpenGrepClean();
    const env = { PATH: `${binDirectory}:${process.env['PATH'] ?? ''}` };

    const plain = runCli(['--target', fixture, '--tools', 'opengrep', '--no-graph'], env);
    expect(plain.status).toBe(0);

    const proven = runCli(['--target', fixture, '--tools', 'opengrep', '--no-graph', '--prove'], env);
    expect(proven.status).toBe(2);
    expect(proven.output).toMatch(/Prove: not attempted \(the graph is off/);
    expect(proven.stderr).toContain('the proof layer was unavailable or inconclusive where --prove was requested');
  });

  it('marks a failed scan failed inside the SARIF it writes, and exits nonzero', () => {
    const run = runCli(['--target', fixture, '--tools', 'betterleaks,opengrep', '--format', 'sarif'], {
      PATH: '',
    });

    const document = JSON.parse(run.stdout) as {
      runs: Array<{
        results: unknown[];
        invocations?: Array<{ executionSuccessful: boolean; toolExecutionNotifications?: Array<{ message: { text: string } }> }>;
      }>;
    };
    const invocation = document.runs[0]?.invocations?.[0];
    expect(invocation?.executionSuccessful).toBe(false);
    expect(invocation?.toolExecutionNotifications?.[0]?.message.text).toMatch(/no scanner completed a scan/);
    expect(document.runs[0]?.results).toEqual([]);
    expect(run.status).toBe(2);
  });
});

/**
 * The container-image target, as a user types it.
 *
 * `--image` is the flag the adapter's `trivy image` branch was unreachable
 * without: before it existed, a user asking for an image got a scan of whatever
 * directory they stood in, and nothing said so. These assertions read the
 * document the process actually wrote, so a flag that parses but never reaches
 * the orchestrator fails here rather than at a demo.
 */
describe('arniko scan --image', () => {
  const alpineImage = readFileSync(
    join(repoRoot, 'tests', 'fixtures', 'output', 'trivy', 'image-alpine-3.19.json'),
    'utf8',
  );

  /** trivy's own log for that scan: the package count the accounting keys on. */
  const alpineLog = readFileSync(
    join(repoRoot, 'tests', 'fixtures', 'output', 'trivy', 'image-alpine-3.19.stderr'),
    'utf8',
  );

  /** A trivy that replays a captured report and log, and records the argv it was given. */
  function fakeTrivy(report: string, exitCode = 0): { dir: string; argv: () => string[] } {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-cli-trivy-'));
    const argvFile = join(directory, 'argv');
    const executable = join(directory, 'trivy');
    writeFileSync(
      executable,
      `#!/bin/sh
if [ "$1" = "version" ] || [ "$1" = "--version" ]; then echo "Version: 0.76.2"; exit 0; fi
printf '%s\\n' "$@" > ${JSON.stringify(argvFile)}
cat <<'LOG' >&2
${alpineLog}
LOG
cat <<'JSON'
${report}
JSON
exit ${exitCode}
`,
    );
    chmodSync(executable, 0o755);
    return { dir: directory, argv: () => readFileSync(argvFile, 'utf8').split('\n').filter(Boolean) };
  }

  /** A trivy cache with one current database record, so the run reports a fresh database. */
  function freshCache(): string {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-cli-trivy-cache-'));
    mkdirSync(join(directory, 'db'), { recursive: true });
    const now = Date.now();
    writeFileSync(
      join(directory, 'db', 'metadata.json'),
      JSON.stringify({
        Version: 2,
        NextUpdate: new Date(now + 20 * 3_600_000).toISOString(),
        UpdatedAt: new Date(now - 4 * 3_600_000).toISOString(),
      }),
    );
    return directory;
  }

  it('scans the image it names, records it at the digest it resolved, and attributes each finding', () => {
    const trivy = fakeTrivy(alpineImage);
    const run = runCli(['--image', 'alpine:3.19', '--format', 'json'], {
      PATH: `${trivy.dir}:${process.env['PATH'] ?? ''}`,
      TRIVY_CACHE_DIR: freshCache(),
    });

    // The adapter was asked for an image, not the current directory.
    expect(trivy.argv()[0], `trivy was invoked as: ${trivy.argv().join(' ')}`).toBe('image');
    expect(trivy.argv()).toContain('alpine:3.19');

    const document = JSON.parse(run.stdout) as {
      scan: { target: { kind: string; value: string; digest: string | null } };
      findings: Array<{ location: { file: string } | null }>;
    };
    expect(document.scan.target.kind).toBe('image');
    expect(document.scan.target.value).toBe('alpine:3.19');
    expect(document.scan.target.digest).toBe(
      'sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1',
    );
    expect(document.findings.length).toBe(7);
    expect(document.findings.map((finding) => finding.location?.file)).toContain('busybox@1.36.1-r20');

    // What the run covered, and what it could not, on the human stream. The
    // heading inside each line carries colour, so the assertions read the line
    // without its escape sequences.
    const plain = run.stderr.replace(/\u001b\[[0-9;]*m/g, '');
    expect(plain).toMatch(/Image: alpine:3\.19 resolved to sha256:6baf4358/);
    expect(plain).toMatch(/Advisory database: trivy-db v2, built .*, fresh \(next update .*\), from .*trivy-cache-/);
    expect(plain).toMatch(/Packages: 15 packages matched/);
    expect(plain).toMatch(/Not inspected: .*end-of-support/);
  });

  it('completes an image with no package axis, naming the axis instead of claiming it', () => {
    const noPackages = readFileSync(
      join(repoRoot, 'tests', 'fixtures', 'output', 'trivy', 'image-no-packages.json'),
      'utf8',
    );
    const trivy = fakeTrivy(noPackages);
    const run = runCli(['--image', 'local/scratch:1'], {
      PATH: `${trivy.dir}:${process.env['PATH'] ?? ''}`,
      TRIVY_CACHE_DIR: freshCache(),
    });

    const plain = run.stdout.replace(/\u001b\[[0-9;]*m/g, '');
    expect(run.status).toBe(0);
    expect(plain).toMatch(/Packages: not applicable/);
    expect(plain).toMatch(/no operating system was detected/);
    expect(plain).not.toMatch(/Packages: \d+ packages matched/);
    expect(plain).toMatch(/No findings in the analysed subset/);
  });

  it('refuses --image with --target instead of picking one of them', () => {
    const run = runCli(['--image', 'alpine:3.19', '--target', fixture]);

    expect(run.status).toBe(3);
    expect(run.output).toMatch(/--image and --target name two different targets/);
  });

  it('refuses --image with --all, which would aim every directory scanner at an image reference', () => {
    const trivy = fakeTrivy(alpineImage);
    const run = runCli(['--image', 'alpine:3.19', '--all'], {
      PATH: `${trivy.dir}:${process.env['PATH'] ?? ''}`,
      TRIVY_CACHE_DIR: freshCache(),
    });

    expect(run.status).toBe(3);
    expect(run.output).toMatch(/--all scans a directory; with --image, name the tools/);
  });

  it('refuses an --image with no reference rather than falling back to a directory scan', () => {
    const run = runCli(['--image', '']);

    expect(run.status).toBe(3);
    expect(run.output).toMatch(/--image needs an image reference/);
  });

  it('fails, with no clean wording, when the image does not exist', () => {
    const trivy = fakeTrivy('', 1);
    const run = runCli(['--image', 'alpine:3.19-does-not-exist'], {
      PATH: `${trivy.dir}:${process.env['PATH'] ?? ''}`,
      TRIVY_CACHE_DIR: freshCache(),
    });

    expect(run.status).toBe(2);
    expect(run.output).toMatch(/Scan did not run/);
    expect(run.output).toMatch(/exited with code 1/);
    expect(run.output).not.toMatch(/No findings detected/i);
  });
});

/**
 * `--history` through the binary a user runs.
 *
 * The library path was tested and the CLI path was not, and that is exactly where
 * a git URL was resolved into `$PWD/https:/host/repo.git` and the remote was
 * never read.
 */
describe('arniko scan --history', () => {
  const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
  const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';

  function git(directory: string, args: string[]): string {
    return execFileSync('git', args, {
      cwd: directory,
      encoding: 'utf8',
      env: {
        ...process.env,
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_CONFIG_SYSTEM: '/dev/null',
        GIT_TERMINAL_PROMPT: '0',
      },
    });
  }

  /** A repository whose only credential was committed and then deleted. */
  function repositoryWithDeletedCredential(): string {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-cli-history-'));
    git(directory, ['init', '-q', '-b', 'main']);
    git(directory, ['config', 'user.name', 'Fixture Author']);
    git(directory, ['config', 'user.email', 'fixture@example.test']);
    git(directory, ['config', 'commit.gpgsign', 'false']);
    writeFileSync(join(directory, 'README.md'), '# fixture\n');
    writeFileSync(
      join(directory, '.env'),
      `AWS_ACCESS_KEY_ID=${KEY_ID}\nAWS_SECRET_ACCESS_KEY=${SECRET_KEY}\n`
    );
    git(directory, ['add', '-A']);
    git(directory, ['commit', '-q', '-m', 'add the credentials']);
    rmSync(join(directory, '.env'));
    git(directory, ['commit', '-qam', 'remove the credentials']);
    return directory;
  }

  it('finds a credential the working tree no longer holds, and fails the gate', () => {
    const directory = repositoryWithDeletedCredential();
    const run = runCli(['--target', directory, '--tools', 'arniko-secrets', '--history', '--no-graph']);

    expect(run.status).toBe(1);
    // The finding's file and line are the deleted one: nothing in the tree holds
    // this value, which is the whole point of the flag.
    expect(run.output).toContain('.env:1');
    expect(run.output).toMatch(/Gate: failed/);
  }, 60_000);

  it('reads a git URL instead of resolving it into a path', () => {
    const directory = repositoryWithDeletedCredential();
    const run = runCli([
      '--target',
      `file://${directory}`,
      '--tools',
      'arniko-secrets',
      '--history',
      '--no-graph',
    ]);

    expect(run.status).toBe(1);
    expect(run.output).not.toMatch(/does not exist/);
    expect(run.output).toContain('.env:1');
  }, 60_000);

  it('keeps a token in the target out of the document it writes', () => {
    // A CI job can hold a credential in the remote URL. The document is stored,
    // so the token must not travel with it. Port 1 refuses at once, which makes
    // the failure local and the scrub observable without a network.
    const run = runCli(
      [
        '--target',
        'https://user:tok3n-secret@127.0.0.1:1/team/repo.git',
        '--tools',
        'arniko-secrets',
        '--history',
        '--no-graph',
        '--format',
        'json',
      ],
      { http_proxy: '', https_proxy: '', all_proxy: '', no_proxy: '*' }
    );

    expect(run.status).toBe(2);
    expect(run.stdout).toContain('[REDACTED]');
    // Both streams: the banner goes to stderr, and a credential in a CI log is
    // the same problem as one in the artifact.
    expect(run.output).not.toContain('tok3n-secret');
  }, 60_000);

  it('reports a failed history scan rather than an empty one', () => {
    const empty = mkdtempSync(join(tmpdir(), 'arniko-cli-not-a-repo-'));
    const run = runCli(['--target', empty, '--tools', 'arniko-secrets', '--history', '--no-graph']);

    expect(run.status).toBe(2);
    expect(run.output).toMatch(/Scan did not run/);
    expect(run.output).toMatch(/not a git repository/);
    expect(run.output).not.toMatch(/No findings detected/i);
  }, 60_000);
});
