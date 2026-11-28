/**
 * Reading the document a scan wrote.
 *
 * This is the false-clean chokepoint of the editor, so every way a document can
 * fail to exist is named here. A surface that read any of these as "no findings"
 * would show an empty panel for a scan that never happened, which is the defect
 * this repository has already shipped five times.
 *
 * Each refusal test starts from the same valid document and breaks one thing, so
 * a test that passes because the fixture was invalid cannot hide in the set.
 */

import { describe, expect, it } from 'vitest';
import { analyse, readAnalysisDocument } from '../../src/lsp/analysis.js';
import { baseInput } from '../contract/fixtures.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ContractDocument } from '../../src/contract/types.js';

async function validDocument(): Promise<ContractDocument> {
  return normaliseScan(baseInput(), new JudgementProtocol({}));
}

describe('reading an analysis document', () => {
  it('accepts a document the scan actually writes', async () => {
    const document = await validDocument();
    const outcome = readAnalysisDocument(JSON.stringify(document));

    expect(outcome.ok).toBe(true);
    if (outcome.ok) expect(outcome.document.findings.length).toBe(document.findings.length);
  });

  it('refuses an empty document and says the scan reported nothing', () => {
    const outcome = readAnalysisDocument('   \n');

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.kind).toBe('empty_document');
  });

  it('refuses a truncated document as unparseable rather than as zero findings', () => {
    const outcome = readAnalysisDocument('{"$schema":"urn:arniko:findings:2","findings":[]');

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.kind).toBe('unparseable_document');
  });

  it('refuses a document that names another contract', async () => {
    const document = await validDocument();
    const outcome = readAnalysisDocument(JSON.stringify({ ...document, schema: 'arniko.findings/1' }));

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.kind).toBe('wrong_contract');
      expect(outcome.failure.reason).toContain('arniko.findings/1');
    }
  });

  it('refuses a document with no findings array, which is not a scan with none', async () => {
    const document = await validDocument();
    const { findings: _findings, ...withoutFindings } = document;
    const outcome = readAnalysisDocument(JSON.stringify(withoutFindings));

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.kind).toBe('not_structured');
  });

  it('refuses a document with no coverage block', async () => {
    const document = await validDocument();
    const { coverage: _coverage, ...withoutCoverage } = document;
    const outcome = readAnalysisDocument(JSON.stringify(withoutCoverage));

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.reason).toContain('coverage');
  });

  it('refuses a document with no scan record', async () => {
    const document = await validDocument();
    const { scan: _scan, ...withoutScan } = document;
    const outcome = readAnalysisDocument(JSON.stringify(withoutScan));

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.reason).toContain('scan record');
  });

  it('refuses JSON that is an array', () => {
    const outcome = readAnalysisDocument('[]');

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.kind).toBe('not_structured');
  });

  it('names a workspace folder that is gone, with the path in the reason', async () => {
    const outcome = await analyse({
      root: '/nonexistent/workspace',
      command: [process.execPath, '-e', 'process.exit(0)'],
      args: [],
      timeoutMs: 1000,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.kind).toBe('workspace_missing');
      expect(outcome.failure.reason).toContain('/nonexistent/workspace');
    }
  });

  it('names the four distinct outcomes in different words', () => {
    const reasons = [
      readAnalysisDocument(''),
      readAnalysisDocument('not json'),
      readAnalysisDocument(JSON.stringify({ $schema: 'urn:arniko:findings:2', schema: 'other' })),
      readAnalysisDocument(JSON.stringify({ $schema: 'urn:arniko:findings:2', schema: 'arniko.findings/2' })),
    ].map((outcome) => (outcome.ok ? 'ok' : outcome.failure.reason));

    expect(new Set(reasons).size).toBe(4);
  });
});
