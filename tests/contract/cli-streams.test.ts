/**
 * Stream discipline, from #11: stdout belongs to the command.
 *
 * `arniko scan --format json` and `--format sarif` write one document to stdout
 * and nothing else — a log line in the middle of a document is a corrupt
 * document, not a log. The contract makes this stricter than it was: the whole
 * document is now emitted at once, after validation, and every progress line
 * goes to stderr.
 *
 * This runs the real CLI against a stand-in `opengrep`, so it exercises the
 * process's actual streams rather than a function's return value.
 */

import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CONTRACT_SCHEMA_URI } from '../../src/contract/types.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

async function fakeOpenGrep(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'arniko-streams-'));
  const binary = join(directory, 'opengrep');
  await writeFile(
    binary,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
cat "${join(repoRoot, 'tests/fixtures/output/opengrep/opengrep.json')}"
exit 0
`,
  );
  await chmod(binary, 0o755);
  return directory;
}

function run(args: string[], binDirectory: string) {
  return spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, PATH: `${binDirectory}:${process.env['PATH'] ?? ''}` },
  });
}

/**
 * `--no-graph` on both cases: this file is about stream discipline, and the
 * fixture's `.env` path is one the code graph cannot analyse, so leaving the
 * analysis on would make these assertions depend on a state this file does not
 * own. `--include-tests` because the fixture lives under `tests/fixtures/` and
 * is excluded by the test-path filter by default; this file is not about that
 * filter. `tests/graph/scan-contract.test.ts` covers the states with the graph
 * on, including the SARIF projection of a recorded route.
 */
describe('the CLI keeps machine output on stdout and logs on stderr', () => {
  it('writes a contract document and nothing else to stdout for --format json', async () => {
    const bin = await fakeOpenGrep();
    const result = run(
      ['scan', '--tools', 'opengrep', '--format', 'json', '--target', 'tests/fixtures/scan', '--no-graph', '--include-tests'],
      bin,
    );

    expect(result.status).toBe(0);

    // Parsed whole, not sliced from the first brace: a banner would fail here.
    const document = JSON.parse(result.stdout) as Record<string, unknown>;
    expect(document['$schema']).toBe(CONTRACT_SCHEMA_URI);
    expect(document['schema']).toBe('arniko.findings/2');
    // A captured opengrep run, not an empty one: if the fixture path moves again
    // the stand-in writes nothing and this fails rather than passing vacuously.
    const findings = document['findings'] as Array<Record<string, unknown>>;
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0]?.['scanner']).toBe('opengrep');
    expect(findings[0]?.['state']).toBeTypeOf('string');
    expect(result.stderr).toContain('Coverage:');
  }, 180_000);

  it('writes a SARIF document and nothing else to stdout for --format sarif', async () => {
    const bin = await fakeOpenGrep();
    const result = run(
      ['scan', '--tools', 'opengrep', '--format', 'sarif', '--target', 'tests/fixtures/scan', '--no-graph', '--include-tests'],
      bin,
    );

    expect(result.status).toBe(0);
    const sarif = JSON.parse(result.stdout) as {
      version: string;
      runs: Array<{ results: Array<Record<string, unknown>> }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]?.results.length).toBeGreaterThan(0);
    expect(sarif.runs[0]?.results[0]?.['properties']).toMatchObject({ 'arniko/state': 'present' });
  }, 180_000);
});
