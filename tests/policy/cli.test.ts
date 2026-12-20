/**
 * `arniko policy` from the command line.
 *
 * The exit code is the contract a pipeline reads, so each test asserts the code
 * and the sentence behind it: 0 pass, 1 a gate tripped, 2 nothing was decided.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { handlePolicyCommand } from '../../src/policy/cli.js';
import { finding } from './helpers.js';

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-cli-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Run {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(argv: string[]): Promise<Run> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const log = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    stdout.push(args.map(String).join(' '));
  });
  const error = vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    stderr.push(args.map(String).join(' '));
  });
  try {
    const code = await handlePolicyCommand(argv);
    return { code, stdout: stdout.join('\n'), stderr: stderr.join('\n') };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

function writeFindings(dir: string, findings: unknown[], name = 'findings.json'): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify({ findings }), 'utf8');
  return path;
}

function writePolicy(dir: string, policy: Record<string, unknown>, name = 'policy.json'): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify({ schema: 'arniko.policy/1', ...policy }), 'utf8');
  return path;
}

describe('arniko policy check', () => {
  it('passes a document with no gates, and reports every snapshot explicitly', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, [finding({ severity: 'high' })]);
    const result = await run(['check', '--findings', findings, '--json', '--now', '2026-12-19T12:00:00Z']);
    expect(result.code).toBe(0);
    const decision = JSON.parse(result.stdout) as { outcome: string; snapshots: Array<{ feed: string }>; prioritized: unknown[] };
    expect(decision.outcome).toBe('pass');
    expect(decision.snapshots.map((snapshot) => snapshot.feed)).toEqual(['kev', 'epss', 'nvd']);
    expect(decision.prioritized).toHaveLength(1);
  });

  it('exits 1 when a gate trips, and names the reason in JSON', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, [finding({ severity: 'critical' })]);
    const policy = writePolicy(dir, { maxSeverity: 'high' });
    const result = await run(['check', '--findings', findings, '--policy', policy, '--json', '--now', '2026-12-19T12:00:00Z']);
    expect(result.code).toBe(1);
    const decision = JSON.parse(result.stdout) as { outcome: string; violations: Array<{ code: string }> };
    expect(decision.outcome).toBe('violation');
    expect(decision.violations[0]?.code).toBe('max_severity');
  });

  it('exits 2 when --findings is missing or unreadable', async () => {
    expect((await run(['check'])).code).toBe(2);
    expect((await run(['check', '--findings', join(scratch(), 'nothing.json')])).code).toBe(2);
  });

  it('exits 2 when the policy file is broken, rather than passing', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, []);
    const policy = join(dir, 'policy.json');
    writeFileSync(policy, '{"schema":"arniko.policy/1","maxSeverity":"urgent"}', 'utf8');
    const result = await run(['check', '--findings', findings, '--policy', policy]);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/maxSeverity/);
  });

  it('refuses an unknown option with 2', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, []);
    const result = await run(['check', '--findings', findings, '--frobnicate']);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/unknown option/);
  });

  it('names a mistyped flag as an unknown option, not as a subcommand', async () => {
    const result = await run(['--frobnicate']);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/unknown option: --frobnicate/);
    expect(result.stderr).not.toMatch(/unknown subcommand/);
  });
});

describe('arniko policy baseline', () => {
  it('writes a baseline, then makes the same document pass the new-only gate, then fails a new finding', async () => {
    const dir = scratch();
    const known = finding({ id: 'fnd_known', severity: 'critical' });
    const findings = writeFindings(dir, [known]);
    const out = join(dir, 'accepted.json');

    const written = await run(['baseline', '--findings', findings, '--out', out, '--reason', 'legacy path']);
    expect(written.code).toBe(0);
    const baseline = JSON.parse(readFileSync(out, 'utf8')) as { schema: string; entries: Array<{ reason: string }> };
    expect(baseline.schema).toBe('arniko.baseline/1');
    expect(baseline.entries[0]?.reason).toBe('legacy path');

    // The policy names the baseline relative to itself: the pair is kept together.
    const policy = writePolicy(dir, { failOnNew: true, baseline: 'accepted.json' });
    expect((await run(['check', '--findings', findings, '--policy', policy, '--now', '2026-12-19T12:00:00Z'])).code).toBe(0);

    const withNew = writeFindings(dir, [known, finding({ id: 'fnd_new', severity: 'low', title: 'a different finding' })], 'again.json');
    const result = await run(['check', '--findings', withNew, '--policy', policy, '--json', '--now', '2026-12-19T12:00:00Z']);
    expect(result.code).toBe(1);
    const decision = JSON.parse(result.stdout) as { counts: { known: number; new: number }; violations: Array<{ code: string; findingId: string }> };
    expect(decision.counts).toMatchObject({ known: 1, new: 1 });
    expect(decision.violations).toEqual([expect.objectContaining({ code: 'new_finding', findingId: 'fnd_new' })]);
  });

  it('re-activates findings when the baseline entry has expired', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, [finding({ id: 'fnd_known' })]);
    const out = join(dir, 'accepted.json');
    expect((await run(['baseline', '--findings', findings, '--out', out, '--reason', 'short', '--expires', '2026-01-01T00:00:00Z'])).code).toBe(0);
    const policy = writePolicy(dir, { failOnNew: true });
    const result = await run(['check', '--findings', findings, '--policy', policy, '--baseline', out, '--now', '2026-12-19T12:00:00Z']);
    expect(result.code).toBe(1);
  });

  it('exits 2 without a reason, because an acceptance has one or it is not one', async () => {
    const dir = scratch();
    const findings = writeFindings(dir, [finding({})]);
    const result = await run(['baseline', '--findings', findings, '--out', join(dir, 'b.json')]);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/--reason is required/);
  });
});

describe('arniko policy help', () => {
  it('prints the usage and the exit codes, and exits 0', async () => {
    const result = await run(['--help']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('arniko policy check');
    expect(result.stdout).toContain('EXIT CODES');
    expect(result.stdout).toContain('2  the command could not run');
  });
});
