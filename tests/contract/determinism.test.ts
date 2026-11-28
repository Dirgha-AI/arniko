/**
 * Determinism: the same input produces the same bytes.
 *
 * A customer has to be able to prove nothing changed between two runs, so a
 * diff between two documents must be empty unless the scan itself differs. The
 * two things that could break that are key insertion order (the canonical
 * serialiser's job) and the order scanners finish in (the normaliser's job).
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson, digest } from '../../src/contract/canonical.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput, FINDINGS, SCANNERS } from './fixtures.js';

/** A protocol with the default refusing graph: deterministic by construction. */
const protocol = () => new JudgementProtocol();

describe('the contract document is deterministic', () => {
  it('serialises two runs over the same input to identical bytes', async () => {
    const first = await normaliseScan(baseInput(), protocol());
    const second = await normaliseScan(baseInput(), protocol());

    expect(canonicalJson(second)).toBe(canonicalJson(first));
    expect(digest(second)).toBe(digest(first));
    expect(Buffer.from(canonicalJson(second)).equals(Buffer.from(canonicalJson(first)))).toBe(true);
  });

  it('produces the same document when scanners finish in another order', async () => {
    const ordered = await normaliseScan(baseInput(), protocol());
    const shuffled = await normaliseScan(
      baseInput({
        scanners: [SCANNERS[2] as (typeof SCANNERS)[number], SCANNERS[0] as (typeof SCANNERS)[number], SCANNERS[3] as (typeof SCANNERS)[number], SCANNERS[1] as (typeof SCANNERS)[number]],
        findings: [FINDINGS[2] as (typeof FINDINGS)[number], FINDINGS[0] as (typeof FINDINGS)[number], FINDINGS[1] as (typeof FINDINGS)[number]],
      }),
      protocol(),
    );

    expect(shuffled.scanners.map((scanner) => scanner.id)).toEqual(['bandit', 'betterleaks', 'opengrep', 'trivy']);
    expect(canonicalJson(shuffled)).toBe(canonicalJson(ordered));
  });

  it('sorts findings most severe first and gives every finding a stable id', async () => {
    const document = await normaliseScan(baseInput(), protocol());

    expect(document.findings.map((finding) => finding.severity)).toEqual(['critical', 'high', 'low']);
    for (const finding of document.findings) expect(finding.id).toMatch(/^fnd_[0-9a-f]{16}$/);

    const again = await normaliseScan(baseInput(), protocol());
    expect(again.findings.map((finding) => finding.id)).toEqual(document.findings.map((finding) => finding.id));
  });

  it('keeps the bytes identical when two findings are identical', async () => {
    const twice = [FINDINGS[1], FINDINGS[1]] as typeof FINDINGS;
    const document = await normaliseScan(baseInput({ findings: twice }), protocol());

    expect(document.findings).toHaveLength(2);
    expect(new Set(document.findings.map((finding) => finding.id)).size).toBe(2);

    const again = await normaliseScan(baseInput({ findings: twice }), protocol());
    expect(canonicalJson(again)).toBe(canonicalJson(document));
  });

  it('writes no timestamp outside the declared fields', async () => {
    const document = await normaliseScan(baseInput(), protocol());
    const serialised = canonicalJson(document);
    const timestamps = (serialised.match(/"\d{4}-\d{2}-\d{2}T[^"]*"/g) ?? []).sort();

    expect(timestamps).toEqual(['"2026-11-24T10:00:00.000Z"', '"2026-11-24T10:00:02.000Z"']);
  });
});
