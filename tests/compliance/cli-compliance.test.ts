/**
 * `arniko compliance` as a user runs it: a contract document on disk, the built
 * CLI spawned as a child process, and the document it writes.
 *
 * The command exists to answer an auditor, so the tests check the two ways it
 * could answer dishonestly: treating an input it could not read as a scan with
 * no findings, and saying nothing about a scanner that never ran.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import { canonicalJsonPretty } from '../../src/contract/canonical.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { FINDINGS, baseInput } from '../contract/fixtures.js';

// Every case here spawns the CLI through tsx and waits for it; on a loaded
// host one run passes 30 seconds, and the default timeout then reports a load
// problem as a product failure. A hang still fails: nothing here runs forever.
vi.setConfig({ testTimeout: 120_000 });

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCompliance(args: string[]): CliRun {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', 'compliance', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_LOG_LEVEL: 'error' },
  });
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

let scanDocPath = '';
let unmappedDocPath = '';
let reportDirectory = '';

beforeAll(async () => {
  reportDirectory = await mkdtemp(join(tmpdir(), 'arniko-compliance-'));

  const document = await normaliseScan(baseInput(), new JudgementProtocol());
  scanDocPath = join(reportDirectory, 'scan.json');
  await writeFile(scanDocPath, `${canonicalJsonPretty(document)}\n`);

  const withUnmapped = await normaliseScan(
    baseInput({
      findings: [
        ...FINDINGS,
        {
          tool: 'custom-scanner',
          severity: 'medium',
          title: 'Unmapped rule',
          description: 'No entry covers this',
          message: 'Unmapped rule: No entry covers this',
          file: 'src/odd.ts',
          line: 7,
          ruleId: 'custom.rule.without.mapping',
          cwe: 'CWE-9999',
        },
      ],
    }),
    new JudgementProtocol(),
  );
  unmappedDocPath = join(reportDirectory, 'scan-unmapped.json');
  await writeFile(unmappedDocPath, `${canonicalJsonPretty(withUnmapped)}\n`);
});

describe('arniko compliance', () => {
  it('writes the auditor document for every framework, naming the coverage gaps', async () => {
    const output = join(reportDirectory, 'report.md');
    const run = runCompliance(['--findings', scanDocPath, '-o', output]);
    expect(run.status).toBe(0);
    expect(run.stderr).toContain('2/4 scanners completed, 1 failed, 1 skipped');

    const markdown = await readFile(output, 'utf8');
    for (const heading of ['NIS2 Directive', 'IEC 62443-4-2', 'NIST SP 800-53', 'SOC 2', 'ISO/IEC 27001', 'PCI DSS 4.0.1']) {
      expect(markdown).toContain(heading);
    }
    expect(markdown).toContain("Scanner 'bandit' failed");
    expect(markdown).toContain("Scanner 'trivy' did not run");
    expect(markdown).toContain('62443-4-2 CR 3.5');
    expect(markdown).toContain('Art.21(2)(e)');
  });

  it('writes a JSON document whose findings all sit under a control or the unmapped list', async () => {
    const output = join(reportDirectory, 'report.json');
    const run = runCompliance(['--findings', scanDocPath, '--format', 'json', '-o', output]);
    expect(run.status).toBe(0);

    const report = JSON.parse(await readFile(output, 'utf8')) as {
      schema: string;
      evidence: { findings: number; mappedInSomeFramework: number; unmapped: number };
      frameworks: Array<{
        framework: string;
        mappedFindings: number;
        notMappedFindings: number;
        unmappedFindings: number;
        controls: Array<{ control: string; findings: Array<{ id: string }> }>;
      }>;
      unmappedFindings: Array<{ id: string; keysTried: string[] }>;
    };

    expect(report.schema).toBe('arniko.compliance-report/1');
    expect(report.evidence.findings).toBe(FINDINGS.length);
    for (const section of report.frameworks) {
      expect(
        section.mappedFindings + section.notMappedFindings + section.unmappedFindings,
        `${section.framework} lost a finding`,
      ).toBe(FINDINGS.length);
      for (const entry of section.controls) expect(entry.findings.length).toBeGreaterThan(0);
    }
    // Every fixture finding is covered by the table, so the unmapped list is empty
    // and the counts say so rather than the list merely being absent.
    expect(report.unmappedFindings).toEqual([]);
    expect(report.evidence.unmapped).toBe(0);
  });

  it('lists a finding the table does not cover, with the keys the lookup tried', async () => {
    const run = runCompliance(['--findings', unmappedDocPath, '--format', 'json']);
    expect(run.status).toBe(0);
    const report = JSON.parse(run.stdout) as {
      evidence: { findings: number; unmapped: number };
      unmappedFindings: Array<{ title: string; keysTried: string[]; reason: string }>;
    };
    expect(report.evidence.findings).toBe(FINDINGS.length + 1);
    expect(report.evidence.unmapped).toBe(1);
    expect(report.unmappedFindings[0]?.title).toBe('Unmapped rule');
    expect(report.unmappedFindings[0]?.keysTried).toEqual([
      'CWE-9999',
      'custom.rule.without.mapping',
      'custom-scanner',
    ]);
    expect(report.unmappedFindings[0]?.reason).toBe('no_control_mapping');

    const markdown = runCompliance(['--findings', unmappedDocPath]).stdout;
    expect(markdown).toContain('## Findings with no mapping');
    expect(markdown).toContain('custom.rule.without.mapping');
  });

  it('reports only the frameworks named on the command line', async () => {
    const run = runCompliance(['--findings', scanDocPath, '--frameworks', 'nis2,iec62443', '--format', 'json']);
    expect(run.status).toBe(0);
    const report = JSON.parse(run.stdout) as { frameworks: Array<{ framework: string }> };
    expect(report.frameworks.map((section) => section.framework)).toEqual(['nis2', 'iec62443']);
  });

  it('refuses a format it does not write instead of printing Markdown under another name', () => {
    for (const format of ['sarif', 'table', 'junit']) {
      const run = runCompliance(['--findings', scanDocPath, '--format', format]);
      expect(run.status, format).toBe(2);
      expect(run.stderr).toContain('is not a compliance format');
      expect(run.stdout).toBe('');
    }
  });

  it('exits nonzero for a scan that did not finish, and still writes the report', async () => {
    const failed = await normaliseScan(
      baseInput({ status: 'failed', error: 'the orchestrator stopped' }),
      new JudgementProtocol(),
    );
    const path = join(reportDirectory, 'failed-scan.json');
    await writeFile(path, `${canonicalJsonPretty(failed)}\n`);

    const run = runCompliance(['--findings', path]);
    expect(run.status).toBe(1);
    expect(run.stdout).toContain("ended as 'failed'");
  });

  it('refuses a framework name it does not know instead of dropping it', () => {
    const run = runCompliance(['--findings', scanDocPath, '--frameworks', 'nis2,soc3']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('unknown framework soc3');
  });

  it('refuses a file that is not a contract document instead of reading it as no findings', async () => {
    const notADocument = join(reportDirectory, 'not-a-scan.json');
    await writeFile(notADocument, JSON.stringify({ findings: [] }));

    const run = runCompliance(['--findings', notADocument]);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain('is not an arniko.findings/2 document');
    expect(run.stdout).toBe('');
  });

  it('asks for a scan document when none is given', () => {
    const run = runCompliance([]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('--findings <file> is required');
  });
});
