/**
 * The attestation: a digest a stranger can recompute, and a signature that is
 * either checked or explicitly absent.
 *
 * The assertions are about evidence. Two builds of one scan must carry one
 * digest; a changed payload byte must fail; entry order must not reach the
 * hash; an unsigned bundle must never read as valid; a bad signature must fail;
 * and verification must not touch the network.
 */

import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildContractDocument, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { iterateZip } from '../../src/dependencies/database/zip.js';
import {
  ATTESTATION_ENTRY,
  ATTESTATION_KEY_ENV,
  ATTESTATION_KEY_FILE_ENV,
  SIGNATURE_ENTRY,
  AttestationKeyError,
  attestationKeyFromPem,
  bundleDigest,
  loadAttestationKey,
  type AttestationKey,
} from '../../src/exporters/attestation.js';
import { BUNDLE_ENTRIES, buildExportBundle, type ExportBundle } from '../../src/exporters/bundle.js';
import { checkExportBundle, verifyExportBundle } from '../../src/exporters/bundleCheck.js';
import { runVerifyBundle, type ExportIo } from '../../src/exporters/cli.js';
import { zipBuffer } from '../../src/exporters/zipWrite.js';
import type { ScannerReport } from '../../src/types/index.js';

const workdir = mkdtempSync(join(tmpdir(), 'arniko-attestation-'));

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

function document(): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-attestation-1',
    status: 'completed',
    target: '/home/salik/private/repo',
    targetKind: 'path',
    findings: FINDINGS,
    scanners: [completed('opengrep'), completed('arniko-secrets')],
    scannerVersions: { opengrep: '1.2.3', 'arniko-secrets': '2.0.0' },
    startedAt: new Date('2026-12-05T10:00:00.000Z'),
    completedAt: new Date('2026-12-05T10:00:02.000Z'),
    engineVersion: '0.3.0',
    analysis: null,
  });
}

function keyPair(): AttestationKey {
  const { privateKey } = generateKeyPairSync('ed25519');
  return attestationKeyFromPem(privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), 'test key');
}

function capture(): { io: ExportIo; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (line) => out.push(line), err: (line) => err.push(line) }, out, err };
}

async function entriesOf(bytes: Buffer): Promise<Map<string, Buffer>> {
  const path = join(workdir, `bundle-${Math.random().toString(16).slice(2)}.zip`);
  writeFileSync(path, bytes);
  const entries = new Map<string, Buffer>();
  for await (const entry of iterateZip(path)) entries.set(entry.name, entry.data);
  return entries;
}

function rezip(entries: Map<string, Buffer>, order?: string[]): Buffer {
  const names = order ?? [...entries.keys()];
  return zipBuffer(names.map((name) => ({ name, data: entries.get(name) as Buffer })));
}

function writeBundle(name: string, bytes: Buffer): string {
  const path = join(workdir, name);
  writeFileSync(path, bytes);
  return path;
}

describe('the bundle digest', () => {
  it('is one value for one scan, unsigned or signed', () => {
    const first = buildExportBundle(document());
    const second = buildExportBundle(document());
    expect(first.attestation.bundle.digest).toBe(second.attestation.bundle.digest);
    expect(first.bytes.equals(second.bytes)).toBe(true);

    const key = keyPair();
    const signedFirst = buildExportBundle(document(), { key });
    const signedSecond = buildExportBundle(document(), { key });
    expect(signedFirst.attestation.bundle.digest).toBe(first.attestation.bundle.digest);
    expect(signedFirst.bytes.equals(signedSecond.bytes)).toBe(true);
  });

  it('does not depend on entry order', () => {
    const bundle = buildExportBundle(document());
    const entries = [
      { name: 'findings.json', data: Buffer.from('{"a":1}\n') },
      { name: 'manifest.json', data: Buffer.from('{"b":2}\n') },
      { name: 'summary.json', data: Buffer.from('{"c":3}\n') },
    ];
    expect(bundleDigest(entries)).toBe(bundleDigest([...entries].reverse()));
    expect(bundleDigest(entries)).toBe(bundleDigest([entries[1]!, entries[2]!, entries[0]!]));
    // The attestation is not covered by its own digest, whatever order it is in.
    expect(bundleDigest([...entries, { name: ATTESTATION_ENTRY, data: bundle.bytes }])).toBe(bundleDigest(entries));
  });

  it('does not depend on platform line endings', () => {
    const lf = [{ name: 'findings.json', data: Buffer.from('{"a":1}\n{"b":2}\n') }];
    const crlf = [{ name: 'findings.json', data: Buffer.from('{"a":1}\r\n{"b":2}\r\n') }];
    expect(bundleDigest(crlf)).toBe(bundleDigest(lf));
  });

  it('records every entry the archive holds, with its stored digest', async () => {
    const bundle = buildExportBundle(document());
    const entries = await entriesOf(bundle.bytes);
    expect(bundle.attestation.bundle.entries.map((entry) => entry.name)).toEqual([
      'findings.json',
      'manifest.json',
      'summary.json',
    ]);
    for (const entry of bundle.attestation.bundle.entries) {
      const body = entries.get(entry.name) as Buffer;
      expect(entry.bytes).toBe(body.length);
      expect(entry.sha256).toBe(`sha256:${createHash('sha256').update(body).digest('hex')}`);
    }
  });
});

describe('the attestation document', () => {
  let bundle: ExportBundle;

  beforeAll(() => {
    bundle = buildExportBundle(document());
  });

  it('names the tool, scanner versions and the adapters that ran', () => {
    expect(bundle.attestation.tool).toEqual({ name: 'arniko', version: '0.3.0' });
    expect(bundle.attestation.scanners).toEqual([
      { id: 'arniko-secrets', version: '2.0.0', status: 'completed' },
      { id: 'opengrep', version: '1.2.3', status: 'completed' },
    ]);
    expect(bundle.attestation.adapters).toEqual(['arniko-secrets', 'opengrep']);
    expect(bundle.attestation.counts).toEqual({
      findings: bundle.findings.summary.findings,
      claims: bundle.findings.summary.claims,
    });
    expect(bundle.attestation.signature).toBe('unsigned');
  });

  it('carries no path, hostname or timestamp', async () => {
    const entries = await entriesOf(bundle.bytes);
    const text = (entries.get(ATTESTATION_ENTRY) as Buffer).toString('utf8');
    expect(text).not.toContain('/home/salik/private/repo');
    expect(text).not.toContain('salik');
    expect(text).not.toContain('hostname');
    expect(text).not.toMatch(/\d{4}-\d{2}-\d{2}T/);
  });

  it('is inside the archive beside the three original entries', async () => {
    const entries = await entriesOf(bundle.bytes);
    expect([...entries.keys()].sort()).toEqual([...BUNDLE_ENTRIES].sort());
    const check = await checkExportBundle(writeBundle('checked.zip', bundle.bytes));
    expect(check.ok, check.problems.map((problem) => problem.code).join(', ')).toBe(true);
    expect(check.attestationVerification?.status).toBe('unsigned');
  });
});

describe('verification', () => {
  it('calls an unsigned bundle unsigned, never valid', async () => {
    const path = writeBundle('unsigned.zip', buildExportBundle(document()).bytes);
    const result = await verifyExportBundle(path);
    expect(result.ok).toBe(true);
    expect(result.status).toBe('unsigned');

    const { io, out } = capture();
    const code = await runVerifyBundle({ bundle: path, json: false }, io);
    expect(code).toBe(3);
    expect(out.join('\n')).toContain('not verified');
  });

  it('fails a one-byte payload tamper', async () => {
    const bundle = buildExportBundle(document());
    const entries = await entriesOf(bundle.bytes);
    const findings = entries.get('findings.json') as Buffer;
    const text = findings.toString('utf8');
    // One byte in a value: the JSON still parses, so only the digest can catch it.
    const tampered = text.replace('"findings": 2', '"findings": 3');
    expect(tampered).not.toBe(text);
    entries.set('findings.json', Buffer.from(tampered, 'utf8'));

    const path = writeBundle('tampered.zip', rezip(entries));
    const result = await verifyExportBundle(path);
    expect(result.ok).toBe(false);
    expect(result.status).toBe('failed');
    expect(result.problems.map((problem) => problem.code)).toContain('digest_mismatch');

    const { io } = capture();
    expect(await runVerifyBundle({ bundle: path, json: false }, io)).toBe(1);
  });

  it('re-orders the manifest without changing the digest or the verdict', async () => {
    const bundle = buildExportBundle(document());
    const entries = await entriesOf(bundle.bytes);
    const reordered = rezip(entries, [
      'summary.json',
      ATTESTATION_ENTRY,
      'findings.json',
      'manifest.json',
    ]);
    const path = writeBundle('reordered.zip', reordered);
    const result = await verifyExportBundle(path);
    expect(result.ok, result.problems.map((problem) => `${problem.code}: ${problem.detail}`).join('; ')).toBe(true);
    expect(result.attestation?.bundle.digest).toBe(bundle.attestation.bundle.digest);
  });

  it('verifies a signed bundle and a pinned key, and refuses another key', async () => {
    const key = keyPair();
    const other = keyPair();
    const bundle = buildExportBundle(document(), { key });
    const path = writeBundle('signed.zip', bundle.bytes);
    expect(bundle.signature).toBeDefined();
    expect(bundle.attestation.signature).toBe('detached');

    const plain = await verifyExportBundle(path);
    expect(plain.ok, plain.problems.map((problem) => problem.detail).join('; ')).toBe(true);
    expect(plain.status).toBe('valid');

    const pinned = await verifyExportBundle(path, { publicKey: key.publicKey });
    expect(pinned.ok, pinned.problems.map((problem) => problem.detail).join('; ')).toBe(true);
    expect(pinned.status).toBe('valid');
    expect(pinned.attestationVerification?.keySource).toBe('pinned');

    const wrong = await verifyExportBundle(path, { publicKey: other.publicKey });
    expect(wrong.ok).toBe(false);
    expect(wrong.problems.map((problem) => problem.code)).toContain('key_mismatch');

    const { io } = capture();
    expect(await runVerifyBundle({ bundle: path, json: false }, io)).toBe(0);
  });

  it('fails a bad signature', async () => {
    const key = keyPair();
    const bundle = buildExportBundle(document(), { key });
    const entries = await entriesOf(bundle.bytes);
    const signature = JSON.parse((entries.get(SIGNATURE_ENTRY) as Buffer).toString('utf8')) as {
      signature: string;
    };
    const raw = Buffer.from(signature.signature, 'base64');
    raw[0] = (raw[0] as number) ^ 0xff;
    signature.signature = raw.toString('base64');
    entries.set(SIGNATURE_ENTRY, Buffer.from(`${JSON.stringify(signature)}\n`, 'utf8'));

    const path = writeBundle('bad-signature.zip', rezip(entries));
    const result = await verifyExportBundle(path);
    expect(result.ok).toBe(false);
    expect(result.status).toBe('failed');
    expect(result.problems.map((problem) => problem.code)).toContain('signature_invalid');
  });

  it('fails when the attestation says detached and the signature is absent', async () => {
    const key = keyPair();
    const bundle = buildExportBundle(document(), { key });
    const entries = await entriesOf(bundle.bytes);
    entries.delete(SIGNATURE_ENTRY);
    const path = writeBundle('missing-signature.zip', rezip(entries));
    const result = await verifyExportBundle(path);
    expect(result.ok).toBe(false);
    expect(result.problems.map((problem) => problem.code)).toContain('signature_missing');
  });

  it('fails when an unsigned attestation carries a signature', async () => {
    const bundle = buildExportBundle(document());
    const entries = await entriesOf(bundle.bytes);
    entries.set(SIGNATURE_ENTRY, Buffer.from('{"schema":"x"}\n', 'utf8'));
    const path = writeBundle('unexpected-signature.zip', rezip(entries));
    const result = await verifyExportBundle(path);
    expect(result.ok).toBe(false);
    expect(result.problems.map((problem) => problem.code)).toContain('signature_unexpected');
  });

  it('does not call the network', async () => {
    for (const file of ['attestation.ts', 'bundleCheck.ts', 'cli.ts']) {
      const source = readFileSync(join(process.cwd(), 'src', 'exporters', file), 'utf8');
      expect(source, `${file} imports a network module`).not.toMatch(/from 'node:(http|https|net|tls|dns)'/);
      expect(source, `${file} calls fetch`).not.toMatch(/\bfetch\s*\(/);
      expect(source, `${file} imports undici`).not.toMatch(/from 'undici'/);
    }

    const original = globalThis.fetch;
    globalThis.fetch = (() => {
      throw new Error('the network was called');
    }) as typeof fetch;
    try {
      const path = writeBundle('offline.zip', buildExportBundle(document()).bytes);
      const result = await verifyExportBundle(path);
      expect(result.ok).toBe(true);
    } finally {
      globalThis.fetch = original;
    }
  });
});

describe('the signing key', () => {
  it('is optional, and both sources at once are refused', () => {
    expect(loadAttestationKey({})).toBeNull();
    expect(() =>
      loadAttestationKey({ [ATTESTATION_KEY_ENV]: 'x', [ATTESTATION_KEY_FILE_ENV]: 'y' }),
    ).toThrow(AttestationKeyError);
  });

  it('refuses text that is not an Ed25519 private key', () => {
    expect(() => attestationKeyFromPem('not a key', 'the test')).toThrow(AttestationKeyError);
    expect(() => loadAttestationKey({ [ATTESTATION_KEY_ENV]: 'not a key' })).toThrow(AttestationKeyError);
  });
});
