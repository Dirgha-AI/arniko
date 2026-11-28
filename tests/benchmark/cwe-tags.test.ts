/**
 * The CWE-tag seam: a rule that names the defect under a neighbouring
 * identifier is a detection, and the harness has to be able to say so.
 *
 * The numbers here are constructed rather than measured, because what is being
 * checked is arithmetic: one finding, one label, two matching conventions, and
 * the difference between them is exactly the finding. The measured version of
 * this question is the OWASP run itself; this file only proves the mechanism.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadCweTags, normaliseTag, tagsFor } from '../../src/benchmark/cweTags.js';
import { matchesCase, scoreSuite, type SuiteFinding } from '../../src/benchmark/suiteScore.js';
import type { SuiteCase } from '../../src/benchmark/suite.js';

const roots: string[] = [];

function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-cwe-'));
  roots.push(root);
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const PACK = `
rules:
  - id: arniko.weak-crypto.python
    metadata:
      cwe: ['CWE-328: Use of a Weak Hash', 'CWE-327: Broken or Risky Crypto']
  - id: arniko.code-injection.python
    metadata:
      cwe: 'CWE-94: Code Injection'
  - id: arniko.weak-cryptography.python
    metadata:
      cwe: ['CWE-327']
`;

function packOnDisk(): string {
  const root = scratch();
  writeFileSync(join(root, 'pack.yml'), PACK);
  return root;
}

describe('reading the tags a rule declares', () => {
  it('keeps every tag, not only the first, and normalises the id', () => {
    const tags = loadCweTags([packOnDisk()]);
    expect(tags.get('arniko.weak-crypto.python')).toEqual(['CWE-328', 'CWE-327']);
    expect(tags.get('arniko.code-injection.python')).toEqual(['CWE-94']);
  });

  it('normalises a bare number and a decorated tag to the same id', () => {
    expect(normaliseTag(89)).toBe('CWE-89');
    expect(normaliseTag('CWE-89: SQL Injection')).toBe('CWE-89');
    expect(normaliseTag('not a cwe')).toBeNull();
  });

  it('reads a tag list rather than a first tag', () => {
    const reported = 'home.user.rules.python-web.arniko.weak-crypto.python';
    const tags = loadCweTags([packOnDisk()]);
    expect(tagsFor(reported, 'CWE-327', tags)).toEqual(['CWE-328', 'CWE-327']);
  });

  it('matches the longest declared rule id, on a segment boundary', () => {
    const tags = loadCweTags([packOnDisk()]);
    // `weak-crypto` must not answer for `weak-cryptography`.
    expect(tagsFor('pack.arniko.weak-cryptography.python', 'CWE-999', tags)).toEqual(['CWE-327', 'CWE-999']);
  });

  it('reads a pack named as a file, which is how rules.extra reaches it', () => {
    // A pinned pack arrives as `rules/python-web/python-web.yml`, not as a
    // directory. Walking only directories read nothing and the mode was inert
    // wherever it mattered.
    const file = join(packOnDisk(), 'pack.yml');
    const tags = loadCweTags([file]);
    expect(tags.get('arniko.weak-crypto.python')).toEqual(['CWE-328', 'CWE-327']);
  });

  it('never invents a tag for a rule the pack does not declare', () => {
    const tags = loadCweTags([packOnDisk()]);
    expect(tagsFor('pack.some-upstream-rule', 'CWE-79', tags)).toEqual(['CWE-79']);
  });
});

const CASE: SuiteCase = {
  id: 'BenchmarkTest00001',
  category: 'hash',
  positive: true,
  where: { files: ['testcode/BenchmarkTest00001.py'], cwes: ['CWE-328'] },
};

function aFinding(overrides: Partial<SuiteFinding> = {}): SuiteFinding {
  return {
    scanner: 'opengrep',
    rule: 'arniko.weak-crypto.python',
    cwe: 'CWE-327',
    cwes: ['CWE-327', 'CWE-328'],
    file: 'testcode/BenchmarkTest00001.py',
    line: 64,
    state: 'present',
    ...overrides,
  };
}

describe('the two matching conventions', () => {
  it('refuses a neighboring identifier when only the reported tag counts', () => {
    expect(matchesCase(CASE, aFinding(), { cwe: 'first' })).toBe(false);
  });

  it('accepts it when any declared tag counts', () => {
    expect(matchesCase(CASE, aFinding(), { cwe: 'any' })).toBe(true);
  });

  it('still refuses a case the rule does not describe, under either convention', () => {
    const other: SuiteCase = { ...CASE, where: { files: CASE.where.files, cwes: ['CWE-22'] } };
    expect(matchesCase(other, aFinding(), { cwe: 'any' })).toBe(false);
    expect(matchesCase(other, aFinding(), { cwe: 'first' })).toBe(false);
  });

  it('scores one real detection as a miss or a catch depending on the convention', () => {
    const scored = (mode: 'first' | 'any') =>
      scoreSuite({
        cases: [CASE],
        findings: [aFinding()],
        scannedFiles: new Set(['testcode/BenchmarkTest00001.py']),
        stopped: [],
        complete: true,
        cweTagMode: mode,
      });
    expect(scored('first').completeness.caught).toBe(0);
    expect(scored('first').standard.tp).toBe(0);
    expect(scored('any').completeness.caught).toBe(1);
    expect(scored('any').standard.tp).toBe(1);
  });

  it('does not let a multi-tag rule claim a safe twin', () => {
    const safe: SuiteCase = { ...CASE, positive: false, where: { files: CASE.where.files, cwes: ['CWE-328'] } };
    const result = scoreSuite({
      cases: [safe],
      findings: [aFinding()],
      scannedFiles: new Set(['testcode/BenchmarkTest00001.py']),
      stopped: [],
      complete: true,
      cweTagMode: 'any',
    });
    // A finding on a labelled place under the labelled CWE is a false positive,
    // not a true negative: the convention changes nothing about the claim.
    expect(result.standard.fp).toBe(1);
  });
});
