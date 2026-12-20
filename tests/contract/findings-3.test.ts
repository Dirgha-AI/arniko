/**
 * Major 3 of the findings contract: the dynamic-evidence arm of `exploitable`,
 * and the guarantee that it does not weaken major 2.
 *
 * The point of these tests is the second one: a document that claims
 * `exploitable` and carries no executed proof and no oracle evidence must be
 * refused — by the schema and by the semantic check — while a document that
 * carries transcripts and a digest is accepted.
 */
import { describe, expect, it } from 'vitest';
import { contractIssues, contractIssuesV3, readContractDocument, semanticIssues } from '../../src/contract/validate.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { documentForState } from './fixtures.js';

const URN3 = 'urn:arniko:findings:3';

async function v3Doc(): Promise<Record<string, unknown>> {
  const base = (await documentForState('present')) as unknown as Record<string, unknown>;
  const engine = { ...(base.engine as Record<string, unknown>), contract: 'arniko.findings/3' };
  return { ...base, $schema: URN3, schema: 'arniko.findings/3', schema_version: 3, engine };
}

function dynamicEvidence() {
  return {
    oracle: 'differential',
    transcripts: [
      {
        request: { method: 'GET', url: 'http://127.0.0.1:8080/api/users/1', headers: { 'x-user': 'alice' } },
        response: { status: 200, headers: {}, bodyDigest: `sha256:${'a'.repeat(64)}` },
        evidenceRef: 'ev_0123456789abcdef',
      },
    ],
    transcriptDigest: `sha256:${'b'.repeat(64)}`,
    replayCommand: 'curl -s -H "x-user: alice" http://127.0.0.1:8080/api/users/1',
    scopeVerdicts: [{ decision: 'allow', mandateDigest: `sha256:${'c'.repeat(64)}` }],
    executedAt: '2026-12-19T00:00:00.000Z',
  };
}

describe('arniko.findings/3', () => {
  it('accepts a well-formed major-3 document and names its version', () => {
    return v3Doc().then((doc) => {
      expect(contractIssuesV3(doc)).toEqual([]);
      const read = readContractDocument(doc);
      expect(read.schema).toBe('arniko.findings/3');
    });
  });

  it('still reads a major-2 document unchanged', async () => {
    const doc = await documentForState('present');
    expect(contractIssues(doc)).toEqual([]);
    expect(readContractDocument(doc).schema).toBe('arniko.findings/2');
  });

  it('REJECTS exploitable with no executed proof and no dynamic evidence', async () => {
    const doc = await v3Doc();
    const findings = doc.findings as Array<Record<string, unknown>> & Array<{ state: string }>;
    const states = doc.states as Record<string, number>;
    const finding = findings[0] as Record<string, unknown> & { state: string };
    const before = states[finding.state];
    expect(before).toBeGreaterThan(0);
    states[finding.state] = before! - 1;
    finding.state = 'exploitable';
    (finding.judgement as { verdict: string }).verdict = 'exploitable';
    finding.stateSupport = { kind: 'file_line', ref: 'src/example.ts:1' };
    delete finding.evidence;
    states.exploitable = (states.exploitable ?? 0) + 1;

    const issues = contractIssuesV3(doc);
    expect(issues.length).toBeGreaterThan(0);
    expect(issues.join('\n')).toMatch(/exploitable|dynamic|evidence|anyOf/i);
  });

  it('REJECTS exploitable by the semantic check when evidence is stripped after schema-shaped input', async () => {
    const doc = (await v3Doc()) as unknown as ContractDocument;
    const f = doc.findings[0] as unknown as Record<string, unknown>;
    f.state = 'exploitable';
    f.stateSupport = { kind: 'file_line', ref: 'src/example.ts:1' };
    delete f.evidence;
    const issues = semanticIssues(doc, 3);
    expect(issues.join('\n')).toMatch(/exploitable requires executable proof or oracle dynamic evidence/);
  });

  it('ACCEPTS exploitable carried by dynamic evidence', async () => {
    const doc = await v3Doc();
    const states = doc.states as Record<string, number>;
    const findings = doc.findings as Array<Record<string, unknown> & { state: string }>;
    const finding = findings[0] as Record<string, unknown> & { state: string };
    const before = states[finding.state];
    expect(before).toBeGreaterThan(0);
    states[finding.state] = before! - 1;
    finding.state = 'exploitable';
    (finding.judgement as { verdict: string }).verdict = 'exploitable';
    finding.stateSupport = { kind: 'file_line', ref: 'src/example.ts:1' };
    finding.evidence = { dynamic: dynamicEvidence() };
    states.exploitable = (states.exploitable ?? 0) + 1;

    expect(contractIssuesV3(doc)).toEqual([]);
  });

  it('REJECTS dynamic evidence with no transcripts', async () => {
    const doc = await v3Doc();
    const states = doc.states as Record<string, number>;
    const findings = doc.findings as Array<Record<string, unknown> & { state: string }>;
    const finding = findings[0] as Record<string, unknown> & { state: string };
    const before = states[finding.state];
    expect(before).toBeGreaterThan(0);
    states[finding.state] = before! - 1;
    finding.state = 'exploitable';
    (finding.judgement as { verdict: string }).verdict = 'exploitable';
    finding.stateSupport = { kind: 'file_line', ref: 'src/example.ts:1' };
    const ev = dynamicEvidence();
    ev.transcripts = [];
    finding.evidence = { dynamic: ev };
    states.exploitable = (states.exploitable ?? 0) + 1;

    expect(contractIssuesV3(doc).length).toBeGreaterThan(0);
  });

  it('REJECTS a document whose discriminator disagrees with its schema string', async () => {
    const doc = await v3Doc();
    doc.schema_version = 2;
    expect(contractIssuesV3(doc).length).toBeGreaterThan(0);
  });
});
