/**
 * Binary probe v2: missing, corrupt and wrong-version are distinct outcomes.
 *
 * A binary that is not installed is a skip; a binary that exits non-zero, hangs,
 * dies from a signal or prints something that is not a version is a corrupt
 * install and fails the scanner with `version_unverified`; a version outside the
 * declared range is skipped with `version_unsupported`. None of those may read
 * as a clean or completed scan, and a healthy binary inside the range runs.
 */

import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { deriveCapabilities } from '../../src/capabilities/status.js';
import { scanVerdict } from '../../src/capabilities/verdict.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { failureKindFor, skipReasonFor } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { probeBinary, TOOL_VERSIONS, resetProbeCache } from '../../src/scanners/versions.js';
import { probeUnavailable, resetAvailabilityCache } from '../../src/scanners/availability.js';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';
import { BetterLeaksScanner } from '../../src/scanners/betterleaks.js';
import { baseInput } from '../contract/fixtures.js';

function stub(script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-probe-v2-'));
  const bin = join(dir, 'tool');
  writeFileSync(bin, `#!/bin/sh\n${script}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

function versionStub(version: string): string {
  return stub(`echo "${version}"\nexit 0`);
}

beforeEach(() => {
  resetAvailabilityCache();
  resetProbeCache();
});

describe('TOOL_VERSIONS', () => {
  it('pins measured ranges for the two CI-pinned engines and marks the rest unverified', () => {
    expect(TOOL_VERSIONS['opengrep']).toMatchObject({ min: '2.0.0', verified: true });
    expect(TOOL_VERSIONS['betterleaks']).toMatchObject({ min: '1.10.1', verified: true });
    expect(TOOL_VERSIONS['trivy']?.verified).toBe(false);
  });
});

describe('probeBinary — the missing/corrupt/unsupported/ok matrix', () => {
  it('reports a missing binary as missing (ENOENT)', async () => {
    const missing = join(tmpdir(), `arniko-no-such-probe-${process.pid}-${Date.now()}`);
    await expect(probeBinary(missing, ['--version'], 1_000, 'opengrep')).resolves.toEqual({
      kind: 'missing',
    });
  });

  it('reports a non-zero version command as corrupt', async () => {
    const bin = stub('echo "fatal: broken install" >&2\nexit 7');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe.kind).toBe('corrupt');
    if (probe.kind === 'corrupt') expect(probe.reason).toContain('exited with code 7');
  });

  it('reports a hanging version command as corrupt within the timeout', async () => {
    const bin = stub('sleep 30');
    const startedAt = Date.now();
    const probe = await probeBinary(bin, ['--version'], 200, 'opengrep');
    expect(probe.kind).toBe('corrupt');
    if (probe.kind === 'corrupt') expect(probe.reason).toContain('timed out');
    expect(Date.now() - startedAt).toBeLessThan(2_000);
  });

  it('reports a signal-killed version command as corrupt', async () => {
    const bin = stub('kill -TERM $$');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe.kind).toBe('corrupt');
    if (probe.kind === 'corrupt') expect(probe.reason).toContain('SIGTERM');
  });

  it('reports garbage version output as corrupt', async () => {
    const bin = versionStub('not a version at all');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe.kind).toBe('corrupt');
    if (probe.kind === 'corrupt') expect(probe.reason).toContain('not parseable');
  });

  it('reports a version below the minimum as unsupported', async () => {
    const bin = versionStub('1.50.0');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe).toMatchObject({ kind: 'unsupported', version: '1.50.0' });
    if (probe.kind === 'unsupported') expect(probe.range).toContain('2.0.0');
  });

  it('reports a version above the maximum as unsupported', async () => {
    const bin = versionStub('3.0.0');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe).toMatchObject({ kind: 'unsupported', version: '3.0.0' });
    if (probe.kind === 'unsupported') expect(probe.range).toContain('2.99.99');
  });

  it('accepts a clean binary inside the range and parses banners around the version', async () => {
    const bin = versionStub('opengrep version 2.1.4 (build abc)');
    const probe = await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(probe).toMatchObject({ kind: 'ok', version: '2.1.4' });
  });

  it('reads the version from stderr when the tool writes it there', async () => {
    const bin = stub('echo "Version: 1.10.1" >&2\nexit 0');
    await expect(probeBinary(bin, ['version'], 1_000, 'betterleaks')).resolves.toMatchObject({
      kind: 'ok',
      version: '1.10.1',
    });
  });

  it('caches the probe and reset clears it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-probe-cache-'));
    const tally = join(dir, 'count');
    const bin = join(dir, 'tool');
    writeFileSync(bin, `#!/bin/sh\nprintf x >> "${tally}"\necho "2.0.0"\nexit 0\n`);
    chmodSync(bin, 0o755);

    const first = await Promise.all([
      probeBinary(bin, ['--version'], 1_000, 'opengrep'),
      probeBinary(bin, ['--version'], 1_000, 'opengrep'),
    ]);
    expect(first[0]).toMatchObject({ kind: 'ok', version: '2.0.0' });
    const { readFileSync } = await import('node:fs');
    expect(readFileSync(tally, 'utf8')).toHaveLength(1);

    resetAvailabilityCache();
    await probeBinary(bin, ['--version'], 1_000, 'opengrep');
    expect(readFileSync(tally, 'utf8')).toHaveLength(2);
  });
});

describe('probe outcomes map onto the contract vocabulary', () => {
  const target = { type: 'codebase' as const, identifier: '.' };

  it('maps missing to skipped/binary_missing, unsupported to skipped/version_unsupported, corrupt to failed/version_unverified', async () => {
    const missing = probeUnavailable(
      'opengrep',
      target,
      new Date(),
      { kind: 'missing' },
      'opengrep',
      ['--version'],
    );
    expect(missing?.status).toBe('skipped');
    expect(skipReasonFor(missing?.reason)).toBe('binary_missing');

    const unsupported = probeUnavailable(
      'opengrep',
      target,
      new Date(),
      { kind: 'unsupported', version: '1.50.0', range: '>=2.0.0 <=2.99.99' },
      'opengrep',
      ['--version'],
    );
    expect(unsupported?.status).toBe('skipped');
    expect(skipReasonFor(unsupported?.reason)).toBe('version_unsupported');

    const corrupt = probeUnavailable(
      'opengrep',
      target,
      new Date(),
      { kind: 'corrupt', reason: 'exited with code 7' },
      'opengrep',
      ['--version'],
    );
    expect(corrupt?.status).toBe('failed');
    expect(corrupt?.failureKind).toBe('version_unverified');
    expect(failureKindFor(corrupt?.reason)).toBe('version_unverified');

    const ok = probeUnavailable(
      'opengrep',
      target,
      new Date(),
      { kind: 'ok', version: '2.0.0', raw: '2.0.0' },
      'opengrep',
      ['--version'],
    );
    expect(ok).toBeNull();
  });

  it('derives binary_corrupt and version_unsupported capability statuses', () => {
    const unsupported = deriveCapabilities(
      [
        {
          id: 'opengrep',
          version: null,
          status: 'skipped',
          skipReason: 'version_unsupported',
          failureKind: null,
          reason: 'opengrep version 1.50.0 is outside the supported range >=2.0.0 (version_unsupported)',
          durationMs: null,
          findings: 0,
        },
      ],
      [],
    );
    expect(unsupported.capabilities[0]?.status).toBe('version_unsupported');
    expect(unsupported.complete).toBe(false);

    const corrupt = deriveCapabilities(
      [
        {
          id: 'opengrep',
          version: null,
          status: 'failed',
          skipReason: null,
          failureKind: 'version_unverified',
          reason: 'opengrep version check failed (version_unverified): exited with code 7',
          durationMs: 5,
          findings: 0,
        },
      ],
      [],
    );
    expect(corrupt.capabilities[0]?.status).toBe('binary_corrupt');
    expect(corrupt.complete).toBe(false);
  });

  it('normaliseScan carries the status through, rejects tampering, and keeps the verdict non-clean', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [
          {
            tool: 'opengrep',
            status: 'failed',
            durationMs: 10,
            findings: 0,
            reason: 'opengrep version check failed (version_unverified): garbage',
            failureKind: 'version_unverified',
          },
        ],
        scannerVersions: { opengrep: null },
      }),
      new JudgementProtocol(),
    );
    expect(document.scanners[0]?.failureKind).toBe('version_unverified');
    expect(document.scanners[0]?.version).toBeNull();
    expect(document.coverage.capabilities?.[0]?.status).toBe('binary_corrupt');
    expect(document.coverage.complete).toBe(false);
    expect(scanVerdict(document)).toBe('inconclusive');
    expect(contractIssues(document)).toEqual([]);

    const unsupported = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [
          {
            tool: 'betterleaks',
            status: 'skipped',
            durationMs: 0,
            findings: 0,
            reason: 'betterleaks version 1.2.3 is outside the supported range >=1.10.1 (version_unsupported)',
          },
        ],
        scannerVersions: { betterleaks: null },
      }),
      new JudgementProtocol(),
    );
    expect(unsupported.scanners[0]?.skipReason).toBe('version_unsupported');
    expect(unsupported.coverage.capabilities?.[0]?.status).toBe('version_unsupported');
    expect(scanVerdict(unsupported)).toBe('inconclusive');

    const tampered = structuredClone(document) as ContractDocument;
    tampered.scanners[0]!.status = 'skipped';
    tampered.scanners[0]!.skipReason = 'binary_missing';
    tampered.scanners[0]!.failureKind = null;
    tampered.scanners[0]!.durationMs = null;
    tampered.coverage.capabilities![0]!.status = 'binary_corrupt';
    expect(contractIssues(tampered).join('\n')).toContain('binary_corrupt requires a failed scanner');
  });
});

describe('adapters distinguish the three broken states', () => {
  it('opengrep: missing → skipped, below-min → skipped version_unsupported, corrupt → failed version_unverified, clean → completed', async () => {
    const target = { type: 'codebase' as const, identifier: 'tests/fixtures/scan' };

    const missingBin = join(tmpdir(), `arniko-no-opengrep-${process.pid}-${Date.now()}`);
    const missing = await new OpenGrepScanner({ binary: missingBin }).run(target);
    expect(missing.status).toBe('skipped');
    expect(skipReasonFor(missing.reason)).toBe('binary_missing');

    const old = await new OpenGrepScanner({ binary: versionStub('1.50.0') }).run(target);
    expect(old.status).toBe('skipped');
    expect(skipReasonFor(old.reason)).toBe('version_unsupported');

    const corrupt = await new OpenGrepScanner({
      binary: stub('echo "broken" >&2\nexit 9'),
    }).run(target);
    expect(corrupt.status).toBe('failed');
    expect(corrupt.failureKind).toBe('version_unverified');

    const garbage = await new OpenGrepScanner({ binary: versionStub('hello world') }).run(target);
    expect(garbage.status).toBe('failed');
    expect(garbage.failureKind).toBe('version_unverified');

    const cleanBin = stub(
      'if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi\necho \'{"results":[],"errors":[],"paths":{"scanned":["app.py"]}}\''
    );
    const tree = mkdtempSync(join(tmpdir(), 'arniko-probe-tree-'));
    writeFileSync(join(tree, 'app.py'), 'print("hello")\n');
    const clean = await new OpenGrepScanner({ binary: cleanBin }).run({
      type: 'codebase',
      identifier: tree,
    });
    expect(clean.status).toBe('completed');
    expect(clean.findings).toEqual([]);
  }, 20_000);

  it('betterleaks rejects a version below its minimum', async () => {
    const result = await new BetterLeaksScanner({ binary: versionStub('1.2.3') }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    expect(result.status).toBe('skipped');
    expect(skipReasonFor(result.reason)).toBe('version_unsupported');
  });
});
