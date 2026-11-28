/**
 * The evidence document, and the sentence beside each state's limit.
 *
 * A gutter icon implies Arniko looked everywhere. It did not, and the evidence is
 * where that limit is written next to the finding it limits. The tests assert
 * both halves: that the state's own support is named, and that the limit for that
 * state is stated in words a person can act on.
 */

import { describe, expect, it } from 'vitest';
import { evidenceMarkdown, evidenceSummary } from '../../src/lsp/evidence.js';
import { findViolations } from '../../src/contract/present.js';
import { echoedValues } from '../../src/lsp/diagnostics.js';
import { baseInput } from '../contract/fixtures.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { contractFinding } from './document.js';

async function document(): Promise<ContractDocument> {
  return normaliseScan(
    baseInput({
      findings: [],
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 },
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
      ],
    }),
    new JudgementProtocol({}),
  );
}

describe('the evidence for a finding', () => {
  it('names the support the state requires', async () => {
    const doc = await document();
    const reachable = evidenceMarkdown(contractFinding({ state: 'reachable' }), doc);

    expect(reachable).toContain('Support: graph_path');
    expect(reachable).toContain('handleRequest (src/api.ts:10)');
    expect(reachable).toContain('Nothing was executed');
  });

  it('states the limit of each state, in that state`s own words', async () => {
    const doc = await document();
    const limits: Record<string, RegExp> = {
      exploitable: /check ran against this code/,
      reachable: /graph Arniko built/,
      present: /whether a route from an entry point reaches it was not determined/i,
      unreachable: /could still hold one/,
      not_applicable: /rule excluded this finding/,
      unknown: /could not answer/,
    };
    for (const [state, pattern] of Object.entries(limits)) {
      const text = evidenceMarkdown(contractFinding({ state: state as never }), doc);
      expect(text, state).toMatch(pattern);
    }
  });

  it('carries the coverage denominators, so the evidence is about a named surface', async () => {
    const doc = await document();
    const text = evidenceMarkdown(contractFinding(), doc);

    expect(text).toContain('1 of 2 scanners completed');
    expect(text).toContain('trivy');
  });

  it('says when the evidence was gathered, which is what bounds the claim', async () => {
    const doc = await document();
    const text = evidenceMarkdown(contractFinding(), doc, { analysedAt: '2026-11-24T10:00:00.000Z' });

    expect(text).toContain('Analysed at 2026-11-24T10:00:00.000Z');
  });

  it('records a proof beside the finding it proved', async () => {
    const doc = await document();
    const text = evidenceMarkdown(contractFinding({ state: 'reachable' }), doc, {
      proof: { verdict: 'proven', reason: 'the payload changed the response', at: '2026-11-24T12:00:00.000Z' },
    });

    // The scan's own verdict stays visible, and the proof is a record beside it.
    expect(text).toContain('- Scan state: reachable');
    expect(text).toContain('- Proof: proven');
    expect(text).toContain('the payload changed the response');
    expect(text).toContain('the next analysis drops it');
  });

  it('names the image and the assertion, which is what makes the claim checkable', async () => {
    const doc = await document();
    const text = evidenceMarkdown(contractFinding({ state: 'reachable' }), doc, {
      proof: {
        verdict: 'proven',
        reason: 'the payload reached the query',
        at: '2026-11-24T12:00:00.000Z',
        image: 'arniko-verify:node20',
        assertion: 'expected 500 to be 200',
      },
    });

    expect(text).toContain('image arniko-verify:node20');
    expect(text).toContain('assertion expected 500 to be 200');
  });

  it('says a finding was suppressed and why', async () => {
    const doc = await document();
    const text = evidenceMarkdown(
      contractFinding({
        suppression: {
          kind: 'inline',
          source: 'src/db.ts:12',
          reason: 'the query is parameterised by the driver',
          acceptedBy: null,
          recordedAt: '2026-11-01T00:00:00.000Z',
          expires: null,
        },
      }),
      doc,
    );

    expect(text).toContain('Suppressed: inline');
    expect(text).toContain('parameterised by the driver');
  });

  it('reads per the presentation contract for every state', async () => {
    const doc = await document();
    for (const state of ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown'] as const) {
      const text = evidenceMarkdown(contractFinding({ state }), doc);
      expect(findViolations(text, { opaque: echoedValues(doc) }), state).toEqual([]);
    }
  });

  it('keeps a summary short enough for a hover', async () => {
    const doc = await document();
    const summary = evidenceSummary(contractFinding({ state: 'reachable' }), doc);

    expect(summary.split('\n').length).toBeLessThanOrEqual(4);
    expect(summary.length).toBeLessThan(700);
    expect(summary).toContain('scanners completed');
    expect(findViolations(summary, { opaque: echoedValues(doc) })).toEqual([]);
  });
});
