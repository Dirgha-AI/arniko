/**
 * Honesty contract v2 (A1): capability coverage is fail-closed.
 *
 * A scan may say "clean" only when every in-scope capability ran and completed
 * without findings. Every broken state (missing binary, failed scanner, mixed
 * completed+skipped contributors, unmapped scanner, legacy document without the
 * capability block) must leave the verdict inconclusive and the CLI exit code
 * non-zero. The matrix below drives those states directly.
 */

import { describe, expect, it } from 'vitest';
import { deriveCapabilities } from '../../src/capabilities/status.js';
import { scanVerdict } from '../../src/capabilities/verdict.js';
import { scanExitCode, SCAN_EXIT } from '../../src/cliOutcome.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';
import type { ContractDocument, Coverage, ScannerEntry } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput } from '../contract/fixtures.js';

function scanner(
  id: string,
  status: ScannerEntry['status'],
  overrides: Partial<ScannerEntry> = {},
): ScannerEntry {
  return {
    id,
    version: '1.0.0',
    status,
    skipReason: status === 'skipped' ? 'binary_missing' : null,
    failureKind: status === 'failed' ? 'exit_nonzero' : null,
    reason: status === 'completed' ? null : `${id}: ${status}`,
    durationMs: status === 'completed' ? 10 : null,
    findings: 0,
    ...overrides,
  };
}

function coverage(overrides: Partial<Coverage>): Coverage {
  return {
    requested: 1,
    completed: 1,
    skipped: 0,
    failed: 0,
    skippedScanners: [],
    failedScanners: [],
    notLocated: 0,
    analysis: null,
    ...overrides,
  };
}

describe('deriveCapabilities — fail-closed matrix', () => {
  it('marks a completed capability with no findings ran_clean and complete', () => {
    const result = deriveCapabilities([scanner('opengrep', 'completed')], []);
    expect(result.capabilities).toEqual([
      { id: 'sast', status: 'ran_clean', scanners: ['opengrep'], required: true, reason: null },
    ]);
    expect(result.inScope).toEqual(['sast']);
    expect(result.complete).toBe(true);
    expect(result.unverified).toEqual([]);
  });

  it('marks findings when a contributing scanner produced one', () => {
    const result = deriveCapabilities([scanner('opengrep', 'completed', { findings: 1 })], [
      { scanner: 'opengrep' },
    ]);
    expect(result.capabilities[0]?.status).toBe('findings');
    expect(result.complete).toBe(true);
    expect(result.unverified).toEqual([]);
  });

  it.each([
    ['binary_missing' as const, 'binary_missing'],
    ['policy_excluded' as const, 'skipped_by_config'],
    ['unsupported_target' as const, 'not_applicable'],
    ['service_unavailable' as const, 'error'],
  ])('maps a skipped contributor (%s) to %s and never complete', (skipReason, expected) => {
    const result = deriveCapabilities(
      [scanner('opengrep', 'skipped', { skipReason, reason: 'not run' })],
      [],
    );
    expect(result.capabilities[0]?.status).toBe(expected);
    expect(result.complete).toBe(false);
    expect(result.unverified).toEqual(['sast']);
  });

  it('marks a failed contributor error even when another completed', () => {
    const result = deriveCapabilities(
      [
        scanner('opengrep', 'completed'),
        scanner('bandit', 'failed', { failureKind: 'exit_nonzero' }),
      ],
      [],
    );
    expect(result.capabilities[0]?.status).toBe('error');
    expect(result.capabilities[0]?.reason).toContain('bandit');
    expect(result.complete).toBe(false);
  });

  it('marks mixed completed+skipped contributors partial even when the completed one found something', () => {
    const partial = deriveCapabilities(
      [scanner('opengrep', 'completed'), scanner('codeql', 'skipped')],
      [],
    );
    expect(partial.capabilities[0]?.status).toBe('partial');
    expect(partial.complete).toBe(false);

    const withFindings = deriveCapabilities(
      [scanner('opengrep', 'completed'), scanner('codeql', 'skipped')],
      [{ scanner: 'opengrep' }],
    );
    // The capability itself stays partial (a contributor did not run), while
    // the document's summary still reports the finding and the verdict is
    // findings because findings outrank clean.
    expect(withFindings.capabilities[0]?.status).toBe('partial');
    expect(withFindings.complete).toBe(false);
    expect(withFindings.unverified).toEqual(['sast']);
  });

  it('reports a requested scanner with no capability mapping as unsupported, never omitted', () => {
    const result = deriveCapabilities([scanner('mystery-tool', 'completed')], []);
    expect(result.capabilities).toEqual([
      {
        id: 'mystery-tool',
        status: 'unsupported',
        scanners: ['mystery-tool'],
        required: false,
        reason: expect.stringContaining('no capability mapping'),
      },
    ]);
    expect(result.complete).toBe(false);
    expect(result.unverified).toEqual(['mystery-tool']);
  });

  it('is not complete when nothing was requested', () => {
    const result = deriveCapabilities([], []);
    expect(result.capabilities).toEqual([]);
    expect(result.inScope).toEqual([]);
    expect(result.complete).toBe(false);
  });

  it('groups multiple capabilities and verifies them independently', () => {
    const result = deriveCapabilities(
      [
        scanner('opengrep', 'completed'),
        scanner('betterleaks', 'completed'),
        scanner('trivy', 'skipped', { skipReason: 'binary_missing' }),
      ],
      [],
    );
    const statuses = Object.fromEntries(result.capabilities.map((row) => [row.id, row.status]));
    expect(statuses).toEqual({
      container: 'binary_missing',
      sast: 'ran_clean',
      sca: 'binary_missing',
      secrets: 'ran_clean',
    });
    expect(result.complete).toBe(false);
    expect(result.unverified).toEqual(['container', 'sca']);
  });
});

describe('scanVerdict — clean requires positive evidence', () => {
  it('returns findings when the summary has findings', () => {
    expect(
      scanVerdict({
        summary: { total: 1 },
        coverage: coverage({ complete: false, capabilities: [], inScope: [], unverified: [] }),
      }),
    ).toBe('findings');
  });

  it('returns clean only when complete with all rows verified', () => {
    expect(
      scanVerdict({
        summary: { total: 0 },
        coverage: coverage({
          complete: true,
          inScope: ['sast'],
          unverified: [],
          capabilities: [
            { id: 'sast', status: 'ran_clean', scanners: ['opengrep'], required: true, reason: null },
          ],
        }),
      }),
    ).toBe('clean');
  });

  it('returns inconclusive for an incomplete, absent or tampered capability block', () => {
    expect(
      scanVerdict({
        summary: { total: 0 },
        coverage: coverage({ complete: false, inScope: ['sast'], unverified: ['sast'], capabilities: [] }),
      }),
    ).toBe('inconclusive');

    // Legacy document without the block.
    expect(scanVerdict({ summary: { total: 0 }, coverage: coverage({}) })).toBe('inconclusive');

    // Tampered: claims complete while a row is not verified.
    expect(
      scanVerdict({
        summary: { total: 0 },
        coverage: coverage({
          complete: true,
          inScope: ['sast'],
          unverified: [],
          capabilities: [
            { id: 'sast', status: 'partial', scanners: ['opengrep', 'codeql'], required: true, reason: 'x' },
          ],
        }),
      }),
    ).toBe('inconclusive');

    // Tampered: claims complete while unverified is non-empty.
    expect(
      scanVerdict({
        summary: { total: 0 },
        coverage: coverage({
          complete: true,
          inScope: ['sast'],
          unverified: ['sast'],
          capabilities: [
            { id: 'sast', status: 'ran_clean', scanners: ['opengrep'], required: true, reason: null },
          ],
        }),
      }),
    ).toBe('inconclusive');
  });
});

describe('scanExitCode — capability completeness is fail-closed', () => {
  const base = {
    gateTripped: false,
    failed: false,
    nothingRan: false,
    partialCoverage: false,
    allUnknown: false,
    proofUnavailable: false,
  };

  it('passes only when capabilities are complete', () => {
    expect(scanExitCode({ ...base, capabilitiesComplete: true })).toBe(SCAN_EXIT.pass);
  });

  it('is inconclusive when capabilities are incomplete; legacy callers without the flag keep the old decision', () => {
    expect(scanExitCode({ ...base, capabilitiesComplete: false })).toBe(SCAN_EXIT.inconclusive);
    expect(scanExitCode({ ...base })).toBe(SCAN_EXIT.pass);
  });

  it('still reports findings first when the gate tripped', () => {
    expect(
      scanExitCode({ ...base, gateTripped: true, capabilitiesComplete: false }),
    ).toBe(SCAN_EXIT.findings);
  });
});

describe('normaliseScan + validator integration', () => {
  it('writes the capability block and marks incomplete scans unverified', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    expect(document.coverage.capabilities).toBeDefined();
    expect(document.coverage.complete).toBe(false);
    expect(document.coverage.unverified).toContain('sast');
    expect(document.coverage.unverified).toContain('sca');
    expect(scanVerdict(document)).toBe('findings');
  });

  it('produces a clean verdict only for an all-completed scan without findings', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 100, findings: 0 }],
      }),
      new JudgementProtocol(),
    );
    expect(document.coverage.complete).toBe(true);
    expect(document.coverage.unverified).toEqual([]);
    expect(scanVerdict(document)).toBe('clean');
    expect(contractIssues(document)).toEqual([]);
  });

  it('rejects a tampered document that claims complete without verification', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 100, findings: 0 }],
      }),
      new JudgementProtocol(),
    );

    const tampered = structuredClone(document) as ContractDocument;
    tampered.coverage.complete = false;
    tampered.coverage.unverified = ['sast'];
    tampered.coverage.capabilities![0]!.status = 'ran_clean';
    expect(contractIssues(tampered).join('\n')).toContain('/coverage/complete');

    const ranCleanOnSkipped = structuredClone(document) as ContractDocument;
    ranCleanOnSkipped.scanners[0]!.status = 'skipped';
    ranCleanOnSkipped.scanners[0]!.skipReason = 'binary_missing';
    ranCleanOnSkipped.scanners[0]!.reason = 'opengrep: not found on PATH';
    ranCleanOnSkipped.scanners[0]!.durationMs = null;
    ranCleanOnSkipped.scanners[0]!.findings = 0;
    expect(contractIssues(ranCleanOnSkipped).join('\n')).toContain('ran_clean requires every contributing scanner to be completed');

    const fakeFindings = structuredClone(document) as ContractDocument;
    fakeFindings.coverage.capabilities![0]!.status = 'findings';
    fakeFindings.coverage.complete = true;
    fakeFindings.coverage.unverified = [];
    expect(contractIssues(fakeFindings).join('\n')).toContain('findings requires at least one finding');
  });
});
