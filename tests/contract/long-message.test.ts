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

import { describe, expect, it } from 'vitest';
import { MAX_MESSAGE, clampMessage, normaliseScan } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';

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
