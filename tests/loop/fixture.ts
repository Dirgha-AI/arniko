/**
 * A two-commit repository with a planted command injection, and the scans of it.
 *
 * The loop is only as meaningful as the documents it reads, so this fixture
 * produces them the way a user would: a git repository, a scanner that reports
 * findings, and the real `arniko scan` writing a contract document through the
 * normaliser and the code graph. The scanner is a stand-in shell script on PATH,
 * as in `tests/graph/scan-contract.test.ts`, because the loop's subject is the
 * document rather than the detector. The graph is not a stand-in: the states in
 * these documents are the shipped tracer's answers about the real fixture files.
 *
 * Commit A has one route into a shell. Commit B removes that route, so the same
 * sink becomes proven unreachable, and adds a different route into a different
 * shell. Between the two, one finding moves down its file, one file is deleted,
 * one finding stops being reported while its scanner keeps running, and one is
 * only reported by a scanner that is missing from the head scan.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CLI = path.join(REPO_ROOT, 'src', 'cli.ts');

const PACKAGE_JSON = JSON.stringify({ name: 'loop-fixture', version: '0.0.1', dependencies: { express: '^4' } });

const ROUTES_A = `import express from 'express';
import { runCommand } from './service';

const app = express();

app.post('/convert', (req, res) => {
  const target = req.query.target as string;
  runCommand(target);
  res.send('ok');
});
`;

const ROUTES_B = `import express from 'express';
import { runLegacy } from './legacy';

const app = express();

app.get('/health', (_req, res) => {
  res.send('ok');
});

app.post('/export', (req, res) => {
  const name = req.query.name as string;
  runLegacy(name);
  res.send('ok');
});
`;

const SERVICE = `import { child_process } from 'node:child_process';

export function runCommand(cmd: string): void {
  child_process.exec(\`convert \${cmd}\`, () => undefined);
}
`;

const LEGACY_B = `import { child_process } from 'node:child_process';

export function runLegacy(name: string): void {
  child_process.exec(\`export \${name}\`, () => undefined);
}
`;

const ADMIN_A = `const ADMIN = 1;
const KEY = 'placeholder';
const TOKEN = 'admin-token-value';
`;

/** The same three declarations, five lines further down. */
const ADMIN_B = `const ADMIN = 1;
const KEY = 'placeholder';

// Two values the deployment template fills in.
const a = process.env['A'] ?? '';
const b = process.env['B'] ?? '';
const c = process.env['C'] ?? '';

const TOKEN = 'admin-token-value';
`;

const LEGACY_RB = `def render(raw)
  raw
end
`;

const TEMP_TS = `export const scratch = eval('1 + 1');
`;

const APP_ENV = 'SENTINEL=placeholder-value\n';
const KEYS_ENV = 'API_KEY=fixture-service-key\n';

function write(root: string, relative: string, content: string): void {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

function git(root: string, args: string[]): string {
  const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' });
  if (result.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${result.stderr}`);
  return result.stdout.trim();
}

function commit(root: string, message: string): string {
  git(root, ['add', '-A']);
  git(root, ['commit', '-q', '-m', message]);
  return git(root, ['rev-parse', 'HEAD']);
}

/** The stand-in scanner: a version string, then whatever report it was handed. */
function writeScanner(bin: string, name: string, envVariable: string, version: string, optOutWhen?: string): void {
  // The default rule set is more than one pack, so the adapter runs opengrep
  // once per pack. A stand-in that replayed its capture for both calls would
  // report every finding twice and the fixture would be measuring that. The
  // second pack finds nothing in this tree, which is what `optOutWhen` says.
  const optOut = optOutWhen
    ? `case "$*" in
  *${optOutWhen}*) printf '{"results":[],"errors":[],"paths":{"scanned":[]}}'; exit 0 ;;
esac
`
    : '';
  fs.writeFileSync(
    path.join(bin, name),
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "${version}"; exit 0; fi
${optOut}if [ -n "$${envVariable}" ]; then cat "$${envVariable}"; fi
exit 0
`,
  );
  fs.chmodSync(path.join(bin, name), 0o755);
}

function opengrepFinding(target: string, file: string, line: number, rule: string, message: string, cwe: string, severity = 'WARNING'): unknown {
  return {
    check_id: rule,
    path: path.join(target, file),
    start: { line, col: 1 },
    extra: { severity, message, lines: '', metadata: { cwe } },
  };
}

function scan(
  work: string,
  target: string,
  tools: string[],
  report: string,
  out: string,
  trufflehogReport?: string,
  // The exit codes this scan is expected to produce. Default is a clean pass;
  // the one scan that asks for a scanner it has removed names the contract's
  // inconclusive code instead (see the head-without-secrets scan below).
  expectedStatuses: readonly number[] = [0],
): void {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${path.join(work, 'bin')}:${process.env['PATH'] ?? ''}`,
    ARNIKO_FIXTURE_REPORT: report,
  };
  if (trufflehogReport) env['ARNIKO_FIXTURE_TRUFFLEHOG'] = trufflehogReport;
  delete env['ARNIKO_GRAPH'];
  delete env['ARNIKO_GRAPH_INDEX'];

  const result = spawnSync(
    'pnpm',
    ['exec', 'tsx', CLI, 'scan', '--tools', tools.join(','), '--format', 'json', '--target', target, '--output', out],
    { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, env },
  );
  if (result.status === null || !expectedStatuses.includes(result.status)) {
    throw new Error(`scan failed (${result.status}):\n${result.stderr}\n${result.stdout}`);
  }
  // An expected non-zero exit still has to have written its document: the CLI
  // writes `--output` before it returns the exit code, so a missing file here
  // means the scan broke rather than concluded inconclusively.
  if (!fs.existsSync(out)) {
    throw new Error(`scan exited ${result.status} but wrote no document to ${out}:\n${result.stderr}\n${result.stdout}`);
  }
}

export interface LoopFixture {
  /** The repository, whose HEAD is commit B. */
  root: string;
  /** Scratch root: the reports directory and the stand-in binaries. */
  work: string;
  commitA: string;
  commitB: string;
  documents: {
    /** Commit A, scanned with opengrep only: the parity base document. */
    base: string;
    /** Commit B, scanned with opengrep only: the parity head document. */
    head: string;
    /** Commit A, scanned with opengrep and trufflehog. */
    baseWithSecrets: string;
    /** Commit B, with trufflehog requested and absent from PATH. */
    headWithoutSecrets: string;
  };
  cleanup(): void;
}

export function buildLoopFixture(): LoopFixture {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-loop-'));
  const root = path.join(work, 'repo');
  const reports = path.join(work, 'reports');
  const bin = path.join(work, 'bin');
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(reports, { recursive: true });
  fs.mkdirSync(bin, { recursive: true });

  // The graph index is a property of the repository and must not be committed:
  // a stale index in a commit is a second variable in a two-commit fixture.
  write(root, '.gitignore', '.arniko/\n');
  write(root, 'package.json', PACKAGE_JSON);
  write(root, 'app/routes.ts', ROUTES_A);
  write(root, 'app/service.ts', SERVICE);
  write(root, 'app/admin.ts', ADMIN_A);
  write(root, 'app/legacy.rb', LEGACY_RB);
  write(root, 'app/temp.ts', TEMP_TS);
  write(root, 'config/app.env', APP_ENV);
  write(root, 'config/keys.env', KEYS_ENV);

  git(root, ['init', '-q']);
  git(root, ['config', 'user.email', 'fixture@example.invalid']);
  git(root, ['config', 'user.name', 'Loop Fixture']);
  const commitA = commit(root, 'A: one route into a shell');

  const reportA = path.join(reports, 'a.json');
  const reportB = path.join(reports, 'b.json');
  const secretsA = path.join(reports, 'secrets-a.json');

  fs.writeFileSync(
    reportA,
    JSON.stringify({
      results: [
        opengrepFinding(root, 'app/service.ts', 4, 'js.lang.security.detect-child-process', 'child_process.exec with a non-literal command.', 'CWE-78: OS Command Injection', 'ERROR'),
        opengrepFinding(root, 'app/admin.ts', 3, 'js.lang.security.hardcoded-token', 'A credential is written into the source.', 'CWE-798: Use of Hard-coded Credentials'),
        opengrepFinding(root, 'app/legacy.rb', 2, 'ruby.lang.security.eval', 'eval on an unvalidated value.', 'CWE-95: Eval Injection'),
        opengrepFinding(root, 'app/temp.ts', 1, 'js.lang.security.eval-use', 'eval is used.', 'CWE-95: Eval Injection'),
        opengrepFinding(root, 'config/app.env', 1, 'generic.secrets.env-value', 'An environment value looks like a secret.', 'CWE-798: Use of Hard-coded Credentials', 'ERROR'),
      ],
    }),
  );
  fs.writeFileSync(
    secretsA,
    `${JSON.stringify({
      SourceMetadata: { Data: { Filesystem: { file: path.join(root, 'config/keys.env'), line: 1 } } },
      DetectorName: 'Generic',
      Verified: false,
      Raw: 'fixture-service-key',
      Redacted: 'fixture-service-key',
    })}\n`,
  );

  writeScanner(bin, 'opengrep', 'ARNIKO_FIXTURE_REPORT', '1.50.0', 'rules/python-web');
  writeScanner(bin, 'trufflehog', 'ARNIKO_FIXTURE_TRUFFLEHOG', '3.82.0');

  const documents = {
    base: path.join(reports, 'base.json'),
    head: path.join(reports, 'head.json'),
    baseWithSecrets: path.join(reports, 'base-secrets.json'),
    headWithoutSecrets: path.join(reports, 'head-no-secrets.json'),
  };

  scan(work, root, ['opengrep'], reportA, documents.base);
  scan(work, root, ['opengrep', 'trufflehog'], reportA, documents.baseWithSecrets, secretsA);

  write(root, 'app/routes.ts', ROUTES_B);
  write(root, 'app/legacy.ts', LEGACY_B);
  write(root, 'app/admin.ts', ADMIN_B);
  fs.rmSync(path.join(root, 'app/temp.ts'));
  const commitB = commit(root, 'B: close one route, open another');

  fs.writeFileSync(
    reportB,
    JSON.stringify({
      results: [
        opengrepFinding(root, 'app/service.ts', 4, 'js.lang.security.detect-child-process', 'child_process.exec with a non-literal command.', 'CWE-78: OS Command Injection', 'ERROR'),
        opengrepFinding(root, 'app/admin.ts', 9, 'js.lang.security.hardcoded-token', 'A credential is written into the source.', 'CWE-798: Use of Hard-coded Credentials'),
        opengrepFinding(root, 'app/legacy.rb', 2, 'ruby.lang.security.eval', 'eval on an unvalidated value.', 'CWE-95: Eval Injection'),
        opengrepFinding(root, 'app/legacy.ts', 4, 'js.lang.security.detect-child-process', 'child_process.exec with a non-literal command.', 'CWE-78: OS Command Injection', 'ERROR'),
      ],
    }),
  );

  scan(work, root, ['opengrep'], reportB, documents.head);
  // The head scan asks for trufflehog with no binary on PATH, which is how a CI
  // image loses a scanner without anyone deciding to stop looking. Partial
  // coverage is inconclusive under the exit-code contract (`src/cliOutcome.ts`,
  // rule 4), so this scan is expected to exit 2. The document is still written,
  // with trufflehog skipped, which is what the loop tests below assert on.
  // (This assumes no system trufflehog is on PATH, as in the CI node jobs:
  // installing one would quietly un-remove the scanner this scan exists to
  // lose, so the fix for the exit code is here, not a CI install step.)
  fs.rmSync(path.join(bin, 'trufflehog'));
  scan(work, root, ['opengrep', 'trufflehog'], reportB, documents.headWithoutSecrets, undefined, [2]);

  return {
    root,
    work,
    commitA,
    commitB,
    documents,
    cleanup: () => fs.rmSync(work, { recursive: true, force: true }),
  };
}
