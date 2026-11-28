/**
 * `arniko verify` proves a finding by executing it — and never reports a proof it
 * did not run.
 *
 * Two cases:
 *
 *   1. With no sandbox reachable, the record is `inconclusive` and says so. A
 *      verifier that answers "proven" without running anything is worse than no
 *      verifier, so this case is asserted on every run. It runs in a child
 *      process because the sandbox probes the daemon once per process: pointing
 *      one process at a dead socket would poison the next case in the same file.
 *   2. With docker reachable (ARNIKO_E2E_VERIFY=1, set by the compose `verify`
 *      profile), the planted command injection is proven: the generated check ran
 *      in a container and the payload's effect was observed.
 */
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { verifyFinding, type ProofRecord } from '../../src/verify/index.js';
import { REPO_ROOT } from './helpers.js';

const FIXTURE_FILE = 'tests/verify/fixtures/ts/command-injection/vulnerable/src/listing.ts';
const SINK_LINE = 4;

const VERIFY_ENABLED = process.env['ARNIKO_E2E_VERIFY'] === '1';

/** Runs one verification in a fresh process with a dead docker socket. */
function verifyWithoutSandbox(): ProofRecord {
  const script = `
    const { verifyFinding } = await import('${join(REPO_ROOT, 'dist', 'verify', 'index.js')}');
    const record = await verifyFinding({
      finding: { file: '${FIXTURE_FILE}', line: ${SINK_LINE}, cwe: 'CWE-78' },
      projectRoot: ${JSON.stringify(REPO_ROOT)},
      frameworkRoot: ${JSON.stringify(REPO_ROOT)},
    });
    process.stdout.write(JSON.stringify(record));
  `;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    timeout: 180_000,
    env: { ...process.env, DOCKER_HOST: 'unix:///nonexistent/arniko-e2e/docker.sock' },
  });
  expect(result.status, `the verifier crashed: ${result.stderr.slice(-800)}`).toBe(0);
  return JSON.parse(result.stdout) as ProofRecord;
}

describe('arniko verify', () => {
  it('reports inconclusive, naming the missing sandbox, when it cannot run the check', () => {
    const record = verifyWithoutSandbox();
    expect(record.verdict, `a verifier with no sandbox reported ${record.verdict}: ${record.reason}`).toBe('inconclusive');
    expect(record.reason).toMatch(/sandbox|docker/i);
  }, 240_000);

  it.skipIf(!VERIFY_ENABLED)(
    'proves the planted command injection by running it, and says what it ran',
    async () => {
      const record = await verifyFinding({
        finding: { file: FIXTURE_FILE, line: SINK_LINE, cwe: 'CWE-78' },
        projectRoot: REPO_ROOT,
        frameworkRoot: REPO_ROOT,
      });

      expect(record.verdict, `the proof did not land: ${record.reason}`).toBe('proven');
      expect(record.reason).toMatch(/the effect occurred/);
      expect(record.execution?.exitCode, 'the proof container exited non-zero').toBeGreaterThan(0);
      expect(record.execution?.network, 'the proof ran with a network, so its result is not reproducible offline').toBe('none');
      expect(record.assertion?.id).toContain('cwe-78');
    },
    300_000,
  );
});
