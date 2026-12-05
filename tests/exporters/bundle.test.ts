/**
 * The export bundle: a real ZIP, read back with the repository's ZIP reader.
 *
 * The assertions are about evidence, not shape: the manifest's counts must
 * equal the payload's, a partial bundle must say why, and the manifest must
 * carry no finding text and no host path.
 */

import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import type { CanonicalDocument } from '../../src/contract/canonicalFinding.js';
import { buildContractDocument, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { ContractValidationError } from '../../src/contract/validate.js';
import { iterateZip } from '../../src/dependencies/database/zip.js';
import {
  BUNDLE_ENTRIES,
  BUNDLE_SCHEMA,
  SUMMARY_SCHEMA,
  partialReasonsFor,
  writeExportBundle,
  buildExportBundle,
  type BundleManifest,
  type BundleSummary,
} from '../../src/exporters/bundle.js';
import { ZipWriteError, crc32, zipBuffer } from '../../src/exporters/zipWrite.js';
import type { ScannerReport } from '../../src/types/index.js';

const completed = (tool: string): ScannerReport => ({ tool, status: 'completed', durationMs: 5, findings: 1 });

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
    tool: 'bandit',
    severity: 'low',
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

function document(): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-bundle-1',
    status: 'completed',
    target: '/home/salik/private/repo',
    targetKind: 'path',
    findings: FINDINGS,
    scanners: [completed('opengrep'), completed('bandit'), completed('arniko-secrets')],
    startedAt: new Date('2026-12-04T10:00:00.000Z'),
    completedAt: new Date('2026-12-04T10:00:02.000Z'),
    engineVersion: '0.3.0',
    analysis: null,
  });
}

async function readBundle(bytes: Buffer): Promise<Record<string, string>> {
  const root = await mkdtemp(join(tmpdir(), 'arniko-bundle-'));
  try {
    const path = join(root, 'bundle.zip');
    await writeFile(path, bytes);
    const entries: Record<string, string> = {};
    for await (const entry of iterateZip(path)) entries[entry.name] = entry.data.toString('utf8');
    return entries;
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

describe('the export bundle', () => {
  let bundle: ReturnType<typeof buildExportBundle>;
  let entries: Record<string, string>;

  beforeAll(async () => {
    bundle = buildExportBundle(document());
    entries = await readBundle(bundle.bytes);
  });

  it('is a zip with exactly the declared entries', async () => {
    expect(Object.keys(entries).sort()).toEqual([...BUNDLE_ENTRIES]);
    expect(JSON.parse(entries['manifest.json'] as string)).toMatchObject({ schema: BUNDLE_SCHEMA });
    expect(JSON.parse(entries['summary.json'] as string)).toMatchObject({ schema: SUMMARY_SCHEMA });
  });

  it('merges the duplicate across scanners and keeps both claims', () => {
    const findings = JSON.parse(entries['findings.json'] as string) as CanonicalDocument;
    expect(findings.summary).toMatchObject({ findings: 2, claims: 3, merged: 1 });
    const sql = findings.findings.find((entry) => entry.rule === 'sql-injection');
    expect(sql?.sources.map((claim) => claim.scanner).sort()).toEqual(['bandit', 'opengrep']);
  });

  it('records the payload digests the manifest names', () => {
    const manifest = JSON.parse(entries['manifest.json'] as string) as BundleManifest;
    expect(manifest.entries.map((entry) => entry.name)).toEqual(['findings.json', 'summary.json']);
    for (const entry of manifest.entries) {
      const body = entries[entry.name] as string;
      expect(entry.bytes).toBe(Buffer.byteLength(body, 'utf8'));
      expect(entry.sha256).toBe(`sha256:${createHash('sha256').update(body, 'utf8').digest('hex')}`);
    }
  });

  it('publishes counts that equal the payload', () => {
    const manifest = JSON.parse(entries['manifest.json'] as string) as BundleManifest;
    const findings = JSON.parse(entries['findings.json'] as string) as CanonicalDocument;
    const summary = JSON.parse(entries['summary.json'] as string) as BundleSummary;
    expect(manifest.counts.findings).toBe(findings.summary.findings);
    expect(manifest.counts.claims).toBe(findings.summary.claims);
    expect(manifest.counts.byState).toEqual(findings.summary.byState);
    expect(summary.findings).toEqual(findings.summary);
  });

  it('is complete for a completed scan whose scanners all completed', () => {
    expect(bundle.manifest.completeness).toBe('complete');
    expect(bundle.manifest.partialReasons).toEqual([]);
  });

  it('names no finding text and no host path in the manifest', () => {
    const text = entries['manifest.json'] as string;
    for (const finding of FINDINGS) {
      expect(text).not.toContain(finding.title);
      expect(text).not.toContain(finding.message as string);
      expect(text).not.toContain(finding.evidence as string);
    }
    expect(text).not.toContain('/home/salik/private/repo');
    expect(JSON.parse(text).scan.target).toEqual({ kind: 'path', digest: null });
  });

  it('is byte-identical when built twice', () => {
    expect(buildExportBundle(document()).bytes.equals(bundle.bytes)).toBe(true);
  });
});

describe('partial bundles', () => {
  const partial = (): ContractDocument =>
    buildContractDocument({
      scanId: 'scan-bundle-partial',
      status: 'failed',
      target: null,
      findings: [FINDINGS[0] as ContractFindingInput],
      scanners: [
        completed('opengrep'),
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
        { tool: 'bandit', status: 'failed', durationMs: 9, findings: 0, reason: 'bandit exited with status 2' },
      ],
      engineVersion: '0.3.0',
    });

  it('marks a stopped scan partial and names every reason', () => {
    const bundle = buildExportBundle(partial());
    expect(bundle.manifest.completeness).toBe('partial');
    expect(bundle.manifest.partialReasons).toEqual([
      'scan_failed',
      'scanner_failed:bandit',
      'scanner_skipped:trivy',
    ]);
    expect(bundle.summary.scanners.failedIds).toEqual(['bandit']);
    expect(bundle.summary.scanners.skippedIds).toEqual(['trivy']);
  });

  it('marks a failed code analysis partial', () => {
    const withFailedGraph = buildContractDocument({
      scanId: 'scan-bundle-graph',
      status: 'completed',
      findings: [FINDINGS[0] as ContractFindingInput],
      scanners: [completed('opengrep')],
      engineVersion: '0.3.0',
      analysis: {
        seen: 3,
        indexed: 1,
        notAnalysed: [{ reason: 'parse_failure', files: ['broken.ts'], count: 2 }],
        graph: { status: 'failed', reason: 'tree-sitter failed to load' },
      },
    });
    expect(partialReasonsFor(withFailedGraph)).toEqual(['analysis_failed']);
  });

  it('does not call a completed scan with a skipped scanner complete', () => {
    const skippedOnly = buildContractDocument({
      scanId: 'scan-bundle-skip',
      status: 'completed',
      findings: [],
      scanners: [
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'not installed' },
        completed('opengrep'),
      ],
      engineVersion: '0.3.0',
    });
    expect(partialReasonsFor(skippedOnly)).toEqual(['scanner_skipped:trivy']);
  });
});

describe('refusals', () => {
  it('produces no bytes for a document that fails the contract', () => {
    const invalid = { ...document(), summary: { ...document().summary, total: 99 } };
    expect(() => buildExportBundle(invalid as ContractDocument)).toThrow(ContractValidationError);
  });

  it('writes the archive when asked', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-bundle-write-'));
    try {
      const path = join(root, 'out.zip');
      const written = writeExportBundle(path, document());
      expect((await readFile(path)).equals(written.bytes)).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('the zip writer', () => {
  it('computes the standard CRC-32 vector', () => {
    expect(crc32(Buffer.from('123456789'))).toBe(0xcbf43926);
  });

  it('writes that CRC into the local header', () => {
    const data = Buffer.from('{"ok":true}');
    const archive = zipBuffer([{ name: 'a.json', data }]);
    expect(archive.readUInt32LE(14)).toBe(crc32(data));
    expect(archive.readUInt32LE(0)).toBe(0x04034b50);
  });

  it('refuses duplicate names', () => {
    expect(() => zipBuffer([{ name: 'a.json', data: Buffer.from('1') }, { name: 'a.json', data: Buffer.from('2') }])).toThrow(
      ZipWriteError,
    );
  });

  it('refuses a name that escapes the archive', () => {
    expect(() => zipBuffer([{ name: '../secret', data: Buffer.from('1') }])).toThrow(ZipWriteError);
    expect(() => zipBuffer([{ name: '/absolute', data: Buffer.from('1') }])).toThrow(ZipWriteError);
    expect(() => zipBuffer([{ name: 'windows\\path', data: Buffer.from('1') }])).toThrow(ZipWriteError);
  });

  it('stores a UTF-8 name as UTF-8', async () => {
    const entries = await readBundle(zipBuffer([{ name: 'résumé.json', data: Buffer.from('{"ok":true}') }]));
    expect(entries['résumé.json']).toBe('{"ok":true}');
  });
});


