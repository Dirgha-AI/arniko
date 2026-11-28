/**
 * The join: a scan, a repository identity, and the graph.
 *
 * The three answers are distinguishable in the output, and none of them is a
 * default: recognised with a class, unrecognised with the remote that failed to
 * match, and graph-unavailable with the loader's own reason.
 */

import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  annotateScan,
  annotateScanAsync,
  findingsFromScan,
  renderAnnotationText,
} from '../../src/knowledge/annotate.js';
import { loadCorpus } from '../../src/knowledge/corpus.js';
import { identifyRepository } from '../../src/knowledge/identity.js';
import type { ImpactEscalator } from '../../src/knowledge/types.js';
import { makeRecord, writeCheckout, writeGraph } from './helpers.js';

const fixtureGraph = fileURLToPath(new URL('../fixtures/energy-graph', import.meta.url));

const scan = {
  findings: [
    { id: 'fnd_1', cwe: 'CWE-78', category: 'sast', severity: 'high', state: 'present', title: 'command injection', scanner: 'opengrep' },
    { id: 'fnd_2', cwe: 'CWE-1104', category: 'dependency', severity: 'medium', state: 'present', title: 'unmaintained dependency', scanner: 'osv' },
  ],
};

const corpusFor = (records: Record<string, unknown>[] = [makeRecord()]) => loadCorpus(writeGraph(records)).corpus;

const now = () => new Date('2026-11-24T00:00:00.000Z');

describe('findingsFromScan', () => {
  it('accepts a document and a bare list, and refuses a document with no findings', () => {
    expect(findingsFromScan(scan)).toHaveLength(2);
    expect(findingsFromScan(scan.findings)).toHaveLength(2);
    expect(() => findingsFromScan({ summary: {} })).toThrow('no findings array');
  });

  it('refuses a finding with no id rather than inventing one', () => {
    expect(() => findingsFromScan({ findings: [{ state: 'present' }] })).toThrow('has no id');
  });

  it('normalises a missing cwe to null instead of an empty string', () => {
    const [first] = findingsFromScan({ findings: [{ id: 'x', state: 'present' }] });
    expect(first?.cwe).toBeNull();
    expect(first?.severity).toBe('unknown');
  });
});

describe('annotateScan', () => {
  it('gives a recognised repository its role, boundary, standards and class', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('git@github.com:acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now });

    expect(doc.repository.recordId).toBe('acme/widget');
    expect(doc.repository.match).toBe('remote-url');
    const first = doc.findings[0]!;
    expect(first.recognised).toBe(true);
    expect(first.energyRole).toBe('test role');
    expect(first.trustBoundary).toBe('field-device-to-control');
    expect(first.standards).toEqual(['modbus']);
    expect(first.impactClass).toBe('control-path-compromise');
    expect(first.controls.length).toBeGreaterThan(0);
    expect(doc.summary).toMatchObject({ annotated: 2, recognised: 2, unrecognised: 0 });
    expect(doc.corpus.records).toBe(1);
    expect(doc.corpus.recordsRejected).toBe(0);
    // A class is only re-derivable if the document names the rules and the graph
    // that produced it. Both travel with the annotation.
    expect(doc.rules).toBe('rama/1');
    expect(first.rule).toMatch(/^rama\/1#/);
    expect(doc.corpus.digest).toMatch(/^sha256:/);
  });

  it('says how many record files the graph refused, so a shrunken graph is visible', () => {
    const dir = writeGraph([makeRecord()], { 'broken.json': '{ nope' });
    const corpus = loadCorpus(dir).corpus;
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: dir, now });
    expect(doc.corpus.records).toBe(1);
    expect(doc.corpus.recordsRejected).toBe(1);
  });

  it('names a repository the graph does not hold, and invents nothing for it', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/someone/elsewhere.git') });
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now });

    expect(doc.repository.recordId).toBeNull();
    expect(doc.repository.remote).toBe('https://github.com/someone/elsewhere.git');
    for (const finding of doc.findings) {
      expect(finding.recognised).toBe(false);
      expect(finding.impactClass).toBeNull();
      expect(finding.energyRole).toBeNull();
      expect(finding.controls).toEqual([]);
      expect(finding.unrecognisedReason).toContain('someone/elsewhere');
    }
  });

  it('says the graph did not load, which is a different fact from an unknown repository', () => {
    const identity = identifyRepository(null, { root: writeCheckout('https://github.com/acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), null, identity, { source: 'missing-graph', now });

    expect(doc.corpus.loaded).toBe(false);
    expect(doc.corpus.reason).toBeTruthy();
    for (const finding of doc.findings) {
      expect(finding.unrecognisedReason).toContain('did not load');
      expect(finding.unrecognisedReason).not.toContain('not in the energy graph');
    }
  });

  it('uses an explicit record name when the checkout has no remote', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout(null), explicit: 'acme/widget' });
    expect(identity.match).toBe('explicit');
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now });
    expect(doc.findings[0]?.recognised).toBe(true);
  });

  it('refuses an explicit name that is not in the graph', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { explicit: 'acme/absent' });
    expect(identity.match).toBe('none');
    expect(identity.reason).toContain('not in the graph');
  });

  it('counts classes and confidences so a reader can see the whole scan', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now });
    expect(doc.summary.byImpact['control-path-compromise']).toBe(1);
    expect(doc.summary.byImpact['supply-chain-into-operations']).toBe(1);
    // The supply-chain verdict rests on a dependency set the fixture record does
    // not carry, which caps it at low. Both findings are `present`, so the
    // other one is medium.
    expect(doc.summary.byConfidence.medium).toBe(1);
    expect(doc.summary.byConfidence.low).toBe(1);
  });
});

describe('annotateScanAsync', () => {
  const unknownCweScan = {
    findings: [{ id: 'fnd_9', cwe: 'CWE-99999', category: 'sast', severity: 'low', state: 'present', title: 'odd', scanner: 'opengrep' }],
  };

  it('records the model and the record it cited', async () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const escalator: ImpactEscalator = {
      id: 'test-model',
      async escalate() {
        return { impactClass: 'operations-availability', confidence: 'medium', usedRecords: ['acme/widget'], rationale: 'read it' };
      },
    };
    const doc = await annotateScanAsync(findingsFromScan(unknownCweScan), corpus, identity, {
      source: 'test-graph',
      now,
      escalator,
    });
    expect(doc.findings[0]?.impactClass).toBe('operations-availability');
    expect(doc.findings[0]?.model?.usedRecords).toEqual(['acme/widget']);
  });

  it('leaves the finding undetermined when the model cites nothing real', async () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const escalator: ImpactEscalator = {
      id: 'test-model',
      async escalate() {
        return { impactClass: 'operations-availability', confidence: 'medium', usedRecords: ['made/up'], rationale: '' };
      },
    };
    const doc = await annotateScanAsync(findingsFromScan(unknownCweScan), corpus, identity, {
      source: 'test-graph',
      now,
      escalator,
    });
    expect(doc.findings[0]?.impactClass).toBeNull();
    expect(doc.findings[0]?.model?.accepted).toBe(false);
  });
});

describe('renderAnnotationText', () => {
  it('prints the trace: record, field, basis and source, then the control', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const text = renderAnnotationText(annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now }));
    expect(text).toContain('acme/widget');
    expect(text).toContain('trust_boundary = field-device-to-control (documented)');
    expect(text).toContain('control iec62443-cr3.1');
  });

  it('prints the loader reason when the graph did not load', () => {
    const identity = identifyRepository(null, { root: writeCheckout(null) });
    const text = renderAnnotationText(annotateScan(findingsFromScan(scan), null, identity, { source: 'missing', now }));
    expect(text).toContain('NOT LOADED');
  });
});

describe('what the independent review found on the decline and loader paths', () => {
  it('does not tell a reader a repository is absent when the graph never loaded', () => {
    const identity = identifyRepository(null, { root: writeCheckout('https://github.com/acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), null, identity, {
      source: 'missing',
      now,
      corpusReason: 'graph directory unreadable: ENOENT',
    });
    expect(doc.repository.reason).toContain('the energy graph did not load: graph directory unreadable: ENOENT');
    expect(doc.repository.reason).not.toContain('is not in the graph');
    expect(doc.findings[0]?.unrecognisedReason).toContain('ENOENT');
    // The reason is stated once, not doubled into the same sentence twice.
    expect(doc.findings[0]?.unrecognisedReason).not.toContain('did not load: the energy graph did not load');
  });

  it('counts a refused file once, even when its aliases also collide', () => {
    const corpus = loadCorpus(
      writeGraph(
        [makeRecord(), makeRecord({ id: 'acme/copy', aliases: ['https://github.com/acme/widget'] })],
        { 'broken.json': '{ nope' },
      ),
    ).corpus;
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const doc = annotateScan(findingsFromScan(scan), corpus, identity, { source: 'test-graph', now });
    expect(doc.corpus.recordsRejected).toBe(1);
  });

  it('counts declines and names the reasons, so neither number is left inferred', () => {
    const corpus = corpusFor();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/widget.git') });
    const mixed = {
      findings: [
        { id: 'fnd_1', cwe: 'CWE-78', category: 'sast', severity: 'high', state: 'present', title: 'a', scanner: 'opengrep' },
        { id: 'fnd_2', cwe: 'CWE-99999', category: 'sast', severity: 'low', state: 'present', title: 'b', scanner: 'opengrep' },
      ],
    };
    const doc = annotateScan(findingsFromScan(mixed), corpus, identity, { source: 'test-graph', now });
    expect(doc.summary.classified).toBe(1);
    expect(doc.summary.declined).toBe(1);
    expect(Object.keys(doc.summary.declinedByReason)).toHaveLength(1);
    expect(renderAnnotationText(doc)).toContain('1 with an operational class, 0 energy-context-only, 1 declined');
  });

  it('loads the fixture graph the test suite ships, so it cannot rot unread', () => {
    const result = loadCorpus(fixtureGraph);
    expect(result.loaded).toBe(true);
    expect(result.issues).toEqual([]);
    expect(result.corpus?.records.size).toBe(3);
    const token = identifyRepository(result.corpus, { root: writeCheckout('git@example.invalid:fixture/ot-component.git') });
    expect(token.recordId).toBe('fixture/ot-component');
  });
});
