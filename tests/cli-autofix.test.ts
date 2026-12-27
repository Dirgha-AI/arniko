/**
 * Autofix through the shipped binary: `arniko scan --autofix [--dryrun]` and
 * `arniko fix --findings`.
 *
 * The unit tests prove the engine patches a site. These prove the flags reach
 * it: a `--dryrun` that wrote the file, or an `--autofix` that never ran, would
 * pass every engine test and fail the user who asked for a preview.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

/** A stand-in opengrep that reports one rule-defined fix on app.py line 2. */
const bin = fakeOpenGrep({
  version: '2.0.0',
  results: [
    {
      check_id: 'use-sys-exit',
      path: 'app.py',
      start: { line: 2, col: 1, offset: 11 },
      end: { line: 2, col: 8, offset: 18 },
      extra: {
        severity: 'MEDIUM',
        message: 'Use sys.exit over the built-in exit',
        lines: 'exit(1)',
        fix: 'sys.exit(1)',
        metadata: {},
      },
    },
  ],
});

function scratchApp(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-cli-autofix-'));
  writeFileSync(join(root, 'app.py'), 'import sys\nexit(1)\n');
  return root;
}

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('arniko scan --autofix', () => {
  it('previews a rule-defined fix with --dryrun and writes nothing', () => {
    const root = scratchApp();
    try {
      const run = runCli(
        ['scan', '--tools', 'opengrep', '--no-graph', '--target', root, '--autofix', '--dryrun'],
        root,
        scannerPathEnv(bin),
      );
      expect(run.status).toBe(0);
      expect(run.output).toContain('Autofix: 1 finding(s) considered, 1 patched');
      expect(run.output).toContain('dry run: no files written');
      expect(run.output).toContain('+sys.exit(1)');
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nexit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('applies a rule-defined fix with --autofix and re-parses the result', () => {
    const root = scratchApp();
    try {
      const run = runCli(
        ['scan', '--tools', 'opengrep', '--no-graph', '--target', root, '--autofix'],
        root,
        scannerPathEnv(bin),
      );
      expect(run.status).toBe(0);
      expect(run.output).toContain('1 file(s) written');
      expect(readFileSync(join(root, 'app.py'), 'utf8')).toBe('import sys\nsys.exit(1)\n');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('refuses --dryrun without --autofix as a usage error', () => {
    const root = scratchApp();
    try {
      const run = runCli(
        ['scan', '--tools', 'opengrep', '--no-graph', '--target', root, '--dryrun'],
        root,
        scannerPathEnv(bin),
      );
      expect(run.status).toBe(3);
      expect(run.stderr).toContain('--dryrun needs --autofix');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('refuses --autofix on an image scan, which has no tree to patch', () => {
    const root = scratchApp();
    try {
      const run = runCli(['scan', '--image', 'alpine:3.19', '--tools', 'trivy', '--autofix'], root);
      expect(run.status).toBe(3);
      expect(run.stderr).toContain('--autofix needs source files');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('arniko fix --findings', () => {
  const document = {
    schema: 'arniko.findings/2',
    findings: [
      {
        id: 'fnd_0000000000000001',
        scanner: 'opengrep',
        rule: 'arniko.weak-crypto.md5',
        severity: 'high',
        title: 'Weak hash',
        message: 'MD5 is not collision resistant',
        cwe: 'CWE-328',
        location: { file: 'hash.py', line: 5, column: 14 },
      },
    ],
  };

  function scratchHash(): string {
    const root = mkdtempSync(join(tmpdir(), 'arniko-cli-fix-'));
    writeFileSync(
      join(root, 'hash.py'),
      'import hashlib\n\n\ndef fingerprint(payload):\n    digest = hashlib.md5(payload).hexdigest()\n    return digest\n',
    );
    writeFileSync(join(root, 'findings.json'), JSON.stringify(document));
    return root;
  }

  it('previews a recipe fix as JSON without writing', () => {
    const root = scratchHash();
    try {
      const run = runCli(
        ['fix', '--findings', join(root, 'findings.json'), '--target', root, '--dryrun', '--format', 'json'],
        root,
      );
      expect(run.status).toBe(0);
      const report = JSON.parse(run.stdout) as {
        dryrun: boolean;
        summary: { patched: number };
        patches: Array<{ diff: string; written?: boolean }>;
      };
      expect(report.dryrun).toBe(true);
      expect(report.summary.patched).toBe(1);
      expect(report.patches[0]?.diff).toContain('+    digest = hashlib.sha256(payload).hexdigest()');
      expect(report.patches[0]?.written).toBeUndefined();
      expect(readFileSync(join(root, 'hash.py'), 'utf8')).toContain('hashlib.md5(payload)');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('writes the recipe fix and prints the diff format', () => {
    const root = scratchHash();
    try {
      const preview = runCli(
        ['fix', '--findings', join(root, 'findings.json'), '--target', root, '--dryrun', '--format', 'diff'],
        root,
      );
      expect(preview.status).toBe(0);
      expect(preview.stdout).toContain('-    digest = hashlib.md5(payload).hexdigest()');
      expect(preview.stdout).toContain('+    digest = hashlib.sha256(payload).hexdigest()');

      const applied = runCli(['fix', '--findings', join(root, 'findings.json'), '--target', root], root);
      expect(applied.status).toBe(0);
      expect(applied.stdout).toContain('1 patched');
      expect(readFileSync(join(root, 'hash.py'), 'utf8')).toContain('hashlib.sha256(payload)');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('exits 1 when a finding has no recipe, so an incomplete run is not a pass', () => {
    const root = scratchHash();
    try {
      writeFileSync(
        join(root, 'findings.json'),
        JSON.stringify({
          findings: [
            {
              id: 'fnd_0000000000000002',
              scanner: 'opengrep',
              rule: 'custom.rule',
              severity: 'low',
              title: 'Custom',
              message: 'No recipe claims this',
              location: { file: 'hash.py', line: 5, column: 1 },
            },
          ],
        }),
      );
      const run = runCli(['fix', '--findings', join(root, 'findings.json'), '--target', root, '--dryrun'], root);
      expect(run.status).toBe(1);
      expect(run.stdout).toContain('no-recipe');
      expect(run.stdout).toContain('gap:');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a malformed fix range instead of crashing', () => {
    const root = scratchHash();
    try {
      writeFileSync(
        join(root, 'findings.json'),
        JSON.stringify({
          findings: [
            {
              id: 'fnd_0000000000000003',
              scanner: 'opengrep',
              rule: 'custom.fix',
              severity: 'low',
              title: 'Rule fix',
              message: 'Malformed range',
              fix: 'safe()',
              fixRange: { start: { line: 5, column: 1 }, end: null },
              location: { file: 'hash.py', line: 5, column: 1 },
            },
          ],
        }),
      );
      const run = runCli(
        ['fix', '--findings', join(root, 'findings.json'), '--target', root, '--dryrun', '--format', 'json'],
        root,
      );
      expect(run.status).toBe(1);
      const report = JSON.parse(run.stdout) as { outcomes: Array<{ status: string; reason?: string }> };
      expect(report.outcomes[0]?.status).toBe('rejected');
      expect(report.outcomes[0]?.reason).toContain('range');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('refuses a missing --findings with a usage error', () => {
    const root = scratchHash();
    try {
      const run = runCli(['fix', '--target', root], root);
      expect(run.status).toBe(3);
      expect(run.stderr).toContain('arniko fix needs --findings');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
