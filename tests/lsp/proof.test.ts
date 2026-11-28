/**
 * Reading a proof record, and the one state it may grant.
 *
 * The defect this file guards is the quiet one: a check that never ran, read as a
 * check that ran and found nothing, and then rendered as a verdict. Every case
 * below asserts that an unreadable or incomplete record lands on `inconclusive`
 * with a reason, and never on `proven`.
 */

import { describe, expect, it } from 'vitest';
import { proofArguments, readProofRecord } from '../../src/lsp/proof.js';
import { contractFinding } from './document.js';

const EXECUTION = {
  image: 'arniko-verify:node20',
  command: ['node', 'check.mjs'],
  exitCode: 1,
  stdout: 'AssertionError: expected 200 to be 500',
  stderr: '',
  durationMs: 1400,
};

const ASSERTION = {
  message: 'the injected payload changed the response',
  expected: '500',
  received: '200',
};

describe('a proof record', () => {
  it('accepts proven when the record carries an execution and a failing assertion', () => {
    const outcome = readProofRecord(
      JSON.stringify({ verdict: 'proven', reason: 'the payload reached the query', execution: EXECUTION, assertion: ASSERTION }),
    );

    expect(outcome.verdict).toBe('proven');
  });

  it('refuses proven without an execution, and says which part was missing', () => {
    const outcome = readProofRecord(JSON.stringify({ verdict: 'proven', reason: 'trust me', assertion: ASSERTION }));

    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toContain('no execution');
  });

  it('refuses proven without a failing assertion', () => {
    const outcome = readProofRecord(JSON.stringify({ verdict: 'proven', reason: 'trust me', execution: EXECUTION }));

    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toContain('failing assertion');
  });

  it('passes not-reproducible through, because the check did run', () => {
    const outcome = readProofRecord(
      JSON.stringify({ verdict: 'not-reproducible', reason: 'the payload returned 400', execution: EXECUTION }),
    );

    expect(outcome.verdict).toBe('not-reproducible');
    expect(outcome.reason).toContain('400');
  });

  it('is inconclusive with a reason when the command printed nothing', () => {
    const outcome = readProofRecord('   ');

    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toContain('no proof record');
  });

  it('is inconclusive when the output is not a record', () => {
    expect(readProofRecord('error: docker not found').verdict).toBe('inconclusive');
    expect(readProofRecord('[1,2]').reason).toContain('not an object');
  });

  it('names a verdict it does not know instead of guessing one', () => {
    const outcome = readProofRecord(JSON.stringify({ verdict: 'probably-fine', reason: 'x' }));

    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toContain('probably-fine');
  });

  it('supplies a reason when the record has none, rather than an empty sentence', () => {
    const outcome = readProofRecord(JSON.stringify({ verdict: 'inconclusive', reason: '   ' }));

    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toBe('the record gave no reason');
  });
});

describe('the request a proof needs', () => {
  it('asks for a check when the finding has a place and a templated CWE', () => {
    expect(proofArguments(contractFinding({ cwe: 'CWE-89' }))).toEqual([
      'verify',
      '--finding',
      'src/db.ts:12',
      '--cwe',
      'CWE-89',
    ]);
  });

  it('normalises a bare CWE number, as a scanner may report one', () => {
    expect(proofArguments(contractFinding({ cwe: '89' }))).toContain('CWE-89');
  });

  it('asks for nothing when no template exists, so no button makes a promise it cannot keep', () => {
    expect(proofArguments(contractFinding({ cwe: 'CWE-798' }))).toBeNull();
  });

  it('asks for nothing when the finding has no CWE or no line', () => {
    expect(proofArguments(contractFinding({ cwe: null }))).toBeNull();
    expect(proofArguments(contractFinding({ line: null }))).toBeNull();
  });
});
