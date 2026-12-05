/**
 * `arniko export`: one document in, one bundle out, and an exit code a pipeline
 * can trust.
 *
 * The assertions are about the file and the code, not the wording: a complete
 * scan writes the three declared entries and exits 0, a partial scan writes the
 * same archive marked partial and exits 1, and an invalid document writes
 * nothing. The check is exercised against a tampered archive, so a pass proves
 * it compared figures rather than parsed files.
 */

import { createHash, generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { buildContractDocument, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { iterateZip } from '../../src/dependencies/database/zip.js';
import { type BundleManifest, type BundleSummary } from '../../src/exporters/bundle.js';
import { checkExportBundle } from '../../src/exporters/bundleCheck.js';
import {
  ATTESTATION_ENTRY,
  attestedEntries,
  bundleDigest,
  type BundleAttestation,
} from '../../src/exporters/attestation.js';
import {
  ExportUsageError,
  handleExportCommand,
  parseExportArgs,
  runExport,
  type ExportIo,
} from '../../src/exporters/cli.js';
import { zipBuffer } from '../../src/exporters/zipWrite.js';
import type { ScannerReport } from '../../src/types/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-export-'));

afterAll(() => {
  rmSync(workdir, { recursive: true, force: true });
});

const completed = (tool: string): ScannerReport => ({
  tool,
  status: 'completed',
  durationMs: 5,
  findings: 1,
});

const FINDINGS: ContractFindingInput[] = [
  {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input reaches a query',
    message: 'SQL injection: User input reaches a query',
    file: 'src/db.ts',
    line: 12,
    ruleId: 'sql-injection',
    cwe: 'CWE-89',
    evidence: 'db.query(`SELECT ${id}`)',
  },
  {
    tool: 'arniko-secrets',
    severity: 'critical',
    title: 'AWS access key',
    description: 'A key is committed',
    message: 'AWS access key: A key is committed',
    file: 'app/billing.env',
    line: 3,
    category: 'secrets',
    evidence: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
  },
];

function completeDocument(): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-export-1',
    status: 'completed',
    target: '/home/salik/private/repo',
    targetKind: 'path',
    findings: FINDINGS,
    scanners: [completed('opengrep'), completed('arniko-secrets')],
    startedAt: new Date('2026-12-05T10:00:00.000Z'),
    completedAt: new Date('2026-12-05T10:00:02.000Z'),
    engineVersion: '0.3.0',
    analysis: null,
  });
}

function partialDocument(): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-export-partial',
    status: 'completed',
    target: '/home/salik/private/repo',
    targetKind: 'path',
    findings: [FINDINGS[0] as ContractFindingInput],
    scanners: [
      completed('opengrep'),
      { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
    ],
    engineVersion: '0.3.0',
    analysis: null,
  });
}

function writeDocument(name: string, document: unknown): string {
  const path = join(workdir, name);
  writeFileSync(path, JSON.stringify(document));
  return path;
}

function capture(): { io: ExportIo; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: { out: (line) => out.push(line), err: (line) => err.push(line) },
    out,
    err,
  };
}

async function bundleEntries(path: string): Promise<Record<string, Buffer>> {
  const entries: Record<string, Buffer> = {};
  for await (const entry of iterateZip(path)) entries[entry.name] = entry.data;
  return entries;
}

describe('export arguments', () => {
  it('takes one document, an output path and the check flag', () => {
    expect(parseExportArgs(['scan.json', '--out', 'bundle.zip', '--check'])).toMatchObject({
      input: 'scan.json',
      out: 'bundle.zip',
      check: true,
    });
    expect(parseExportArgs(['scan.json', '-o', 'bundle.zip'])).toMatchObject({
      input: 'scan.json',
      out: 'bundle.zip',
      check: false,
    });
  });

  it('refuses an unknown flag rather than dropping it', () => {
    expect(() => parseExportArgs(['scan.json', '--out', 'b.zip', '--chek'])).toThrow(ExportUsageError);
    expect(() => parseExportArgs(['scan.json', '--out', 'b.zip', '--chek'])).toThrow(/Unknown option/);
  });

  it('refuses an output path with no value', () => {
    expect(() => parseExportArgs(['scan.json', '--out'])).toThrow(/needs a file path/);
  });

  it('refuses a run with no document or no destination', () => {
    expect(() => parseExportArgs(['--out', 'b.zip'])).toThrow(/needs a scan document/);
    expect(() => parseExportArgs(['scan.json'])).toThrow(/--out names the bundle/);
  });

  it('answers --help without demanding the other arguments', () => {
    expect(parseExportArgs(['--help'])).toMatchObject({ help: true });
  });
});

describe('a complete scan', () => {
  const document = writeDocument('complete.json', completeDocument());

  it('writes the four declared entries and exits 0', async () => {
    const out = join(workdir, 'complete.zip');
    const { io, out: stdout, err: stderr } = capture();
    const code = await runExport({ input: document, out, check: false }, io);

    expect(code).toBe(0);
    expect(stderr).toEqual([]);
    expect(stdout.join('\n')).toContain('scan-export-1');
    expect(Object.keys(await bundleEntries(out)).sort()).toEqual([
      'attestation.json',
      'findings.json',
      'manifest.json',
      'summary.json',
    ]);
  });

  it('passes --check because every figure matches the payload', async () => {
    const out = join(workdir, 'complete-checked.zip');
    const { io, out: stdout } = capture();
    const code = await runExport({ input: document, out, check: true }, io);

    expect(code).toBe(0);
    expect(stdout.some((line) => line.startsWith('checked '))).toBe(true);
    expect((await checkExportBundle(out)).ok).toBe(true);
  });
});

describe('a partial scan', () => {
  it('writes the archive marked partial and exits 1 with each reason', async () => {
    const input = writeDocument('partial.json', partialDocument());
    const out = join(workdir, 'partial.zip');
    const { io, err: stderr } = capture();
    const code = await runExport({ input, out, check: false }, io);

    expect(code).toBe(1);
    expect(stderr.join('\n')).toContain('partial');
    expect(stderr.join('\n')).toContain('scanner_skipped:trivy');

    const entries = await bundleEntries(out);
    const manifest = JSON.parse((entries['manifest.json'] as Buffer).toString('utf8')) as BundleManifest;
    expect(manifest.completeness).toBe('partial');
    expect(manifest.partialReasons).toEqual(['scanner_skipped:trivy']);
  });
});

describe('refusals', () => {
  it('writes nothing for input that is not JSON', async () => {
    const input = join(workdir, 'broken.json');
    writeFileSync(input, '{"scan":');
    const out = join(workdir, 'broken.zip');
    const { io, err: stderr } = capture();
    const code = await runExport({ input, out, check: false }, io);

    expect(code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(stderr.join('\n')).toContain('is not JSON');
  });

  it('writes nothing for a document that fails the contract', async () => {
    const invalid = { ...completeDocument(), schema: 'arniko.findings/1' };
    const input = writeDocument('invalid.json', invalid);
    const out = join(workdir, 'invalid.zip');
    const { io, err: stderr } = capture();
    const code = await runExport({ input, out, check: false }, io);

    expect(code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(stderr.join('\n')).toContain('does not satisfy arniko.findings/2');
    expect(stderr.join('\n')).toContain('no bundle was written');
  });

  it('exits 1 for a missing input file', async () => {
    const out = join(workdir, 'missing.zip');
    const { io } = capture();
    const code = await runExport({ input: join(workdir, 'absent.json'), out, check: false }, io);
    expect(code).toBe(1);
    expect(existsSync(out)).toBe(false);
  });

  it('returns 2 and prints the usage for a bad command line', async () => {
    const code = await handleExportCommand(['--out', join(workdir, 'nope.zip')]);
    expect(code).toBe(2);
  });

  it('prints the usage for --help and exits 0', async () => {
    expect(await handleExportCommand(['--help'])).toBe(0);
  });
});

describe('--check', () => {
  it('fails an archive whose summary figure was altered', async () => {
    const out = join(workdir, 'tampered-figure.zip');
    const { io } = capture();
    await runExport({ input: writeDocument('for-tamper.json', completeDocument()), out, check: false }, io);

    const entries = await bundleEntries(out);
    const manifest = JSON.parse((entries['manifest.json'] as Buffer).toString('utf8')) as BundleManifest;
    const summary = JSON.parse((entries['summary.json'] as Buffer).toString('utf8')) as BundleSummary;
    summary.findings = { ...summary.findings, findings: summary.findings.findings + 1 };
    writeFileSync(
      out,
      zipBuffer([
        { name: 'findings.json', data: entries['findings.json'] as Buffer },
        { name: 'manifest.json', data: Buffer.from(`${JSON.stringify(manifest)}\n`) },
        { name: 'summary.json', data: Buffer.from(`${JSON.stringify(summary)}\n`) },
        { name: ATTESTATION_ENTRY, data: entries[ATTESTATION_ENTRY] as Buffer },
      ]),
    );

    const result = await checkExportBundle(out);
    expect(result.ok).toBe(false);
    expect(result.problems.map((problem) => problem.code)).toContain('figure_mismatch');
  });

  it('fails an archive whose payload bytes no longer match the manifest digest', async () => {
    const out = join(workdir, 'tampered-bytes.zip');
    const { io } = capture();
    await runExport({ input: writeDocument('for-bytes.json', completeDocument()), out, check: false }, io);

    const entries = await bundleEntries(out);
    const findings = JSON.parse((entries['findings.json'] as Buffer).toString('utf8')) as Record<string, unknown>;
    const altered = Buffer.from(`${JSON.stringify({ ...findings, scan: { ...(findings.scan as object), id: 'scan-other' } })}\n`);
    writeFileSync(
      out,
      zipBuffer([
        { name: 'findings.json', data: altered },
        { name: 'manifest.json', data: entries['manifest.json'] as Buffer },
        { name: 'summary.json', data: entries['summary.json'] as Buffer },
        { name: ATTESTATION_ENTRY, data: entries[ATTESTATION_ENTRY] as Buffer },
      ]),
    );

    const result = await checkExportBundle(out);
    expect(result.ok).toBe(false);
    expect(result.problems.map((problem) => problem.code)).toContain('digest_mismatch');
  });

  it('reports a missing entry instead of treating the archive as fine', async () => {
    const out = join(workdir, 'missing-entry.zip');
    const { io } = capture();
    await runExport({ input: writeDocument('for-entry.json', completeDocument()), out, check: false }, io);

    const entries = await bundleEntries(out);
    writeFileSync(
      out,
      zipBuffer([
        { name: 'findings.json', data: entries['findings.json'] as Buffer },
        { name: 'manifest.json', data: entries['manifest.json'] as Buffer },
      ]),
    );

    expect((await checkExportBundle(out)).problems.map((problem) => problem.code)).toContain('entry_missing');
  });

  it('fails a scanner count that matches the manifest but not the document', async () => {
    // The archive is internally consistent: manifest and summary both say one
    // more scanner completed, and the summary digest is updated. Only the
    // document the bundle was built from can show the figure is wrong.
    const input = writeDocument('for-source.json', completeDocument());
    const out = join(workdir, 'source-scanners.zip');
    const { io } = capture();
    await runExport({ input, out, check: false }, io);

    const entries = await bundleEntries(out);
    const manifest = JSON.parse((entries['manifest.json'] as Buffer).toString('utf8')) as BundleManifest;
    const summary = JSON.parse((entries['summary.json'] as Buffer).toString('utf8')) as BundleSummary;
    summary.scanners = {
      ...summary.scanners,
      requested: summary.scanners.requested + 1,
      completed: summary.scanners.completed + 1,
    };
    manifest.scanners = {
      ...manifest.scanners,
      requested: manifest.scanners.requested + 1,
      completed: manifest.scanners.completed + 1,
    };
    const summaryBytes = Buffer.from(`${JSON.stringify(summary)}\n`);
    manifest.entries = manifest.entries.map((entry) =>
      entry.name === 'summary.json'
        ? {
            name: entry.name,
            bytes: summaryBytes.length,
            sha256: `sha256:${createHash('sha256').update(summaryBytes).digest('hex')}`,
          }
        : entry,
    );
    const manifestBytes = Buffer.from(`${JSON.stringify(manifest)}\n`);
    const covered = [
      { name: 'findings.json', data: entries['findings.json'] as Buffer },
      { name: 'manifest.json', data: manifestBytes },
      { name: 'summary.json', data: summaryBytes },
    ];
    // The archive agrees with itself again: a reader without the source
    // document has nothing to flag. Only the document can show the figure is
    // wrong, which is the property this test exists to check.
    const attestation = JSON.parse(
      (entries[ATTESTATION_ENTRY] as Buffer).toString('utf8'),
    ) as BundleAttestation;
    attestation.bundle.digest = bundleDigest(covered);
    attestation.bundle.entries = attestedEntries(covered);
    writeFileSync(
      out,
      zipBuffer([
        ...covered,
        {
          name: ATTESTATION_ENTRY,
          data: Buffer.from(`${JSON.stringify(attestation)}\n`),
        },
      ]),
    );

    // Its own entries agree with each other, which is why the source is needed.
    expect((await checkExportBundle(out)).ok).toBe(true);
    const result = await checkExportBundle(out, completeDocument());
    expect(result.ok).toBe(false);
    expect(result.problems.map((problem) => problem.detail).join('\n')).toContain(
      'summary.scanners.requested',
    );
  });
});

describe('the built binary', () => {
  it('prints the export usage for --help, not the top-level help', () => {
    const result = spawnSync(process.execPath, [cli, 'export', '--help'], {
      encoding: 'utf8',
      timeout: 60_000,
    });

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Usage: arniko export');
  }, 120_000);

  it('writes the file and exits 0 for a complete document', () => {
    const input = writeDocument('child.json', completeDocument());
    const out = join(workdir, 'child.zip');
    const result = spawnSync(process.execPath, [cli, 'export', input, '--out', out, '--check'], {
      encoding: 'utf8',
      timeout: 60_000,
    });

    expect({ status: result.status, stderr: result.stderr }).toMatchObject({ status: 0 });
    expect(existsSync(out)).toBe(true);
  }, 120_000);

  it('exits 1 for a partial document', () => {
    const input = writeDocument('child-partial.json', partialDocument());
    const out = join(workdir, 'child-partial.zip');
    const result = spawnSync(process.execPath, [cli, 'export', input, '--out', out], {
      encoding: 'utf8',
      timeout: 60_000,
    });

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('scanner_skipped:trivy');
    expect(existsSync(out)).toBe(true);
  }, 120_000);

  it('verifies an unsigned bundle as unsigned, not valid', () => {
    const env = { ...process.env };
    delete env['ARNIKO_ATTESTATION_KEY'];
    delete env['ARNIKO_ATTESTATION_KEY_FILE'];
    const input = writeDocument('verify-unsigned.json', completeDocument());
    const out = join(workdir, 'verify-unsigned.zip');
    const exported = spawnSync(process.execPath, [cli, 'export', input, '--out', out], {
      encoding: 'utf8',
      timeout: 60_000,
      env,
    });
    expect(exported.status).toBe(0);

    const result = spawnSync(process.execPath, [cli, 'verify', out], {
      encoding: 'utf8',
      timeout: 60_000,
      env,
    });
    expect(result.status).toBe(3);
    expect(result.stdout).toContain('unsigned');
    expect(result.stdout).toContain('not verified');
  }, 120_000);

  it('signs with a configured key and proves the pinned key', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const publicPath = join(workdir, 'signer.pem');
    writeFileSync(publicPath, publicKey.export({ type: 'spki', format: 'pem' }).toString());
    const otherPath = join(workdir, 'other.pem');
    writeFileSync(
      otherPath,
      generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    );

    const input = writeDocument('verify-signed.json', completeDocument());
    const out = join(workdir, 'verify-signed.zip');
    const exported = spawnSync(process.execPath, [cli, 'export', input, '--out', out], {
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, ARNIKO_ATTESTATION_KEY: privatePem },
    });
    expect(exported.status).toBe(0);

    const valid = spawnSync(process.execPath, [cli, 'verify', out, '--json'], {
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(valid.status).toBe(0);
    expect((JSON.parse(valid.stdout) as { status: string }).status).toBe('valid');

    const pinned = spawnSync(process.execPath, [cli, 'verify', out, '--public-key', publicPath], {
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(pinned.status).toBe(0);
    expect(pinned.stdout).toContain('valid');

    const wrong = spawnSync(process.execPath, [cli, 'verify', out, '--public-key', otherPath], {
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(wrong.status).toBe(1);
    expect(wrong.stderr).toContain('key_mismatch');
  }, 120_000);
});
