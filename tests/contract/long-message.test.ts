/**
 * A long string from a scanner must not take the whole document with it.
 *
 * The failure this covers is the worst shape a scan can have: bearer wrote a
 * message longer than the schema's 8 KiB cap, validation threw, and the CLI
 * exited 1 having written zero bytes. Every finding from that scan was lost to
 * one field, which is why the OWASP Python suite had no product-level number at
 * all rather than a bad one.
 *
 * Two properties, and the second is the one that makes the first worth having:
 * the document stays valid, and the text that was cut is still readable in the
 * evidence rather than gone.
 */

import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { MAX_MESSAGE, clampMessage, normaliseScan } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';
import { MAX_REASON, clampReason, failedResult, skippedResult } from '../../src/scanners/contract.js';
import { sourceErrorsFromMetadata } from '../../src/scanners/executionErrors.js';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';
import type { ScannerReport } from '../../src/types/index.js';

const LONG = 'The rule matched an expression whose value reaches a sink. '.repeat(400);

function scanWith(message: string, overrides: { title?: string; remediation?: string; cwe?: string } = {}) {
  return normaliseScan({
    scanId: 'scan-long-message',
    status: 'completed',
    target: '/tmp/tree',
    findings: [
      {
        id: 'f1',
        tool: 'bearer',
        ruleId: 'python_lang_path_traversal',
        severity: 'high',
        title: overrides.title ?? 'Path traversal',
        description: message,
        location: { file: 'app/views.py', line: 12 },
        cwe: overrides.cwe ?? 'CWE-22',
        ...(overrides.remediation ? { remediation: overrides.remediation } : {}),
      },
    ],
    scanners: [{ tool: "bearer", status: "completed", durationMs: 5 }],
    engineVersion: '0.3.0',
  } as never);
}

describe('a scanner message past the schema cap', () => {
  it('is clamped with a marker instead of failing the document', () => {
    expect(LONG.length).toBeGreaterThan(MAX_MESSAGE);
    const clamped = clampMessage(LONG);
    expect(clamped.truncated).toBe(true);
    expect(clamped.message.length).toBeLessThanOrEqual(MAX_MESSAGE);
    expect(clamped.message).toMatch(/\[truncated/);
  });

  it('leaves a message under the cap exactly as the scanner wrote it', () => {
    const short = 'A short message.';
    expect(clampMessage(short)).toEqual({ message: short, truncated: false });
  });

  it('keeps the document valid, which is what the whole scan was lost for', async () => {
    const document = await scanWith(LONG);
    expect(contractIssues(document)).toEqual([]);
    expect(document.findings).toHaveLength(1);
  });

  it('puts the cut text in the evidence rather than dropping it', async () => {
    const document = await scanWith(LONG);
    const finding = document.findings[0]!;
    // The scanner quoted no source, so the evidence carries the message's front.
    expect(finding.excerpt).not.toBeNull();
    expect(finding.excerpt).toContain('reaches a sink');
    expect(finding.message).toContain('reaches a sink');
  });

  it('does not overwrite evidence the scanner did supply', async () => {
    const document = await normaliseScan({
      scanId: 'scan-long-message-evidence',
      status: 'completed',
      target: '/tmp/tree',
      findings: [
        {
          id: 'f1',
          tool: 'bearer',
          ruleId: 'r',
          severity: 'high',
          title: 'Path traversal',
          description: LONG,
          evidence: 'open(f"/srv/{name}")',
          location: { file: 'app/views.py', line: 12 },
        },
      ],
      scanners: [{ tool: "bearer", status: "completed", durationMs: 5 }],
      engineVersion: '0.3.0',
    } as never);
    expect(document.findings[0]?.excerpt).toContain('open(f"/srv/{name}")');
  });

  it('bounds a title, a remediation and an identifier the same way', async () => {
    const document = await scanWith('fine', {
      title: 'T'.repeat(900),
      remediation: 'R'.repeat(9000),
      cwe: `CWE-${'9'.repeat(200)}`,
    });
    expect(contractIssues(document)).toEqual([]);
    const finding = document.findings[0]!;
    expect(finding.title.length).toBeLessThanOrEqual(512);
    expect(finding.remediation?.length ?? 0).toBeLessThanOrEqual(8192);
    // An identifier too long to store is not reported rather than half-reported.
    expect(finding.cwe).toBeNull();
  });
});

/**
 * D-041: a scanner's failure reason is bounded by the schema too.
 *
 * On two C repositories (`yaml/libyaml`, `libexpat/libexpat`) opengrep returned
 * a `PartialParsing` error that quoted the whole unparseable file excerpt.
 * `describeErrors` joined up to three messages with no cap, the scanner's
 * `reason` passed the schema's 2,048-character limit, validation threw, and the
 * scan wrote no document — every finding the other scanners produced was lost
 * to one string. The adapter and the contract boundary clamp the reason now.
 */
describe('a scanner reason past the schema cap', () => {
  const target = { type: 'codebase' as const, identifier: '/tmp/tree' };

  function reportOf(result: ReturnType<typeof skippedResult>): ScannerReport {
    return {
      tool: result.tool,
      status: result.status as ScannerReport['status'],
      durationMs: result.durationMs ?? 0,
      findings: result.findings.length,
      ...(result.reason ? { reason: result.reason } : {}),
    };
  }

  /** A stub opengrep that answers its version probe, then replays `payload`. */
  function stubOpengrep(payload: string): { bin: string; tree: string } {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-opengrep-reason-'));
    const tree = join(dir, 'tree');
    mkdirSync(tree);
    writeFileSync(join(tree, 'a.c'), 'int main(void) { return 0; }\n');
    const bin = join(dir, 'opengrep');
    writeFileSync(
      bin,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.2.0"; exit 0; fi
cat <<'PAYLOAD'
${payload}
PAYLOAD
exit 0
`
    );
    chmodSync(bin, 0o755);
    return { bin, tree };
  }

  it('is clamped with a marker instead of failing the document', () => {
    expect(LONG.length).toBeGreaterThan(MAX_REASON);
    const clamped = clampReason(LONG);
    expect(clamped.length).toBeLessThanOrEqual(MAX_REASON);
    expect(clamped).toMatch(/\[truncated\]$/);
    expect(clamped.startsWith(LONG.slice(0, 100))).toBe(true);
  });

  it('leaves a reason under the cap exactly as the scanner wrote it', () => {
    const short = 'opengrep read no files under /tmp/tree';
    expect(clampReason(short)).toBe(short);
  });

  it('bounds a skipped and a failed scanner result at the adapter boundary', () => {
    const skipped = skippedResult('trivy', target, new Date(), LONG);
    const failed = failedResult('bandit', target, new Date(), LONG);
    expect(skipped.reason?.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
    expect(failed.reason?.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
    expect(skipped.reason).toMatch(/\[truncated\]$/);
  });

  it('keeps a document valid when a scanner reason is longer than the schema allows', async () => {
    const document = await normaliseScan({
      scanId: 'scan-long-reason',
      status: 'completed',
      target: '/tmp/tree',
      findings: [],
      scanners: [
        reportOf(skippedResult('opengrep', target, new Date(), LONG)),
        reportOf(failedResult('bandit', target, new Date(), LONG)),
      ],
      engineVersion: '0.2.2',
    } as never);
    expect(contractIssues(document)).toEqual([]);
    for (const scanner of document.scanners) {
      expect(scanner.reason?.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
    }
  });

  it('bounds a rule-source refusal reason the same way', async () => {
    const document = await normaliseScan({
      scanId: 'scan-long-excluded',
      status: 'completed',
      target: '/tmp/tree',
      findings: [],
      scanners: [
        {
          tool: 'opengrep',
          status: 'completed',
          durationMs: 5,
          findings: 0,
          ruleSets: { packs: [], excluded: [{ id: 'semgrep-secrets', reason: LONG }] },
        },
      ],
      engineVersion: '0.2.2',
    } as never);
    expect(contractIssues(document)).toEqual([]);
    expect(document.ruleSets?.excluded[0]?.reason.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
  });

  it('clamps the opengrep PartialParsing reason through the adapter, and the document validates', async () => {
    // The shape libyaml and libexpat produced: opengrep quotes the whole
    // unparseable excerpt in a PartialParsing error, and no results come back.
    const message = `could not parse ${'x'.repeat(6000)}`;
    const payload = JSON.stringify({
      version: '2.2.0',
      results: [],
      errors: [{ code: 2, level: 'error', type: 'PartialParsing', message }],
      paths: { scanned: ['a.c'] },
    });
    const { bin, tree } = stubOpengrep(payload);

    const result = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });
    expect(result.status).toBe('failed');
    expect(result.reason).toContain('PartialParsing');
    expect(result.reason?.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
    expect(result.reason).toMatch(/\[truncated\]$/);
    // The human reason is bounded; CI still receives the structured native
    // diagnostic rather than having to parse that reason or lose the failure.
    expect(sourceErrorsFromMetadata(result.metadata)).toEqual([
      expect.objectContaining({
        id: 'arniko-core', nativeCode: 2, type: 'PartialParsing',
        reason: expect.stringMatching(/^PartialParsing: could not parse /),
      }),
    ]);

    const document = await normaliseScan({
      scanId: 'scan-opengrep-long-reason',
      status: 'completed',
      target: tree,
      findings: [],
      scanners: [reportOf(result)],
      engineVersion: '0.2.2',
    } as never);
    expect(contractIssues(document)).toEqual([]);
    expect(document.scanners[0]?.reason?.length ?? 0).toBeLessThanOrEqual(MAX_REASON);
  });

  it('bounds the warnings a completed opengrep run records', async () => {
    const payload = JSON.stringify({
      version: '2.2.0',
      results: [
        {
          check_id: 'arniko.test.rule',
          path: 'a.c',
          start: { line: 1, col: 1 },
          end: { line: 1, col: 2 },
          extra: {
            severity: 'ERROR',
            message: 'test finding',
            lines: 'strcpy(buf, src);',
            fingerprint: 'fp-1',
            metadata: { cwe: 'CWE-120' },
          },
        },
      ],
      errors: [{ code: 2, level: 'warning', type: 'PartialParsing', message: `could not parse ${'y'.repeat(6000)}` }],
      paths: { scanned: ['a.c'] },
    });
    const { bin, tree } = stubOpengrep(payload);

    const result = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });
    expect(result.status).toBe('completed');
    const warnings = (result.metadata as { warnings?: string } | undefined)?.warnings ?? '';
    expect(warnings.length).toBeLessThanOrEqual(MAX_REASON);
    expect(warnings).toMatch(/\[truncated\]$/);

    const document = await normaliseScan({
      scanId: 'scan-opengrep-warnings',
      status: 'completed',
      target: tree,
      findings: result.findings.map((finding) => ({
        tool: finding.tool,
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        message: finding.description,
        file: finding.location?.file,
        line: finding.location?.line,
        ruleId: finding.ruleId,
        cwe: finding.cwe,
        evidence: typeof finding.evidence === 'string' ? finding.evidence : undefined,
      })),
      scanners: [reportOf(result)],
      engineVersion: '0.2.2',
    } as never);
    expect(contractIssues(document)).toEqual([]);
  });
});
