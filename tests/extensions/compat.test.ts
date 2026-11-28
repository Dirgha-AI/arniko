/**
 * The compatibility contract, asserted.
 *
 * Version negotiation has one job: a check written for another SDK must fail to
 * load with a reason, never run and answer with the wrong meaning.
 */

import { describe, expect, it } from 'vitest';
import {
  CHECK_DOCUMENT_VERSION,
  EXTENSION_SDK_VERSION,
  compatibilityStatement,
  documentVersionSupported,
  satisfies,
} from '../../src/extensions/compat.js';

describe('satisfies', () => {
  it('accepts a caret range that covers this SDK', () => {
    expect(satisfies('^1.0.0')).toBe(true);
    expect(satisfies('^1.4.0')).toBe(false);
  });

  it('rejects another major', () => {
    expect(satisfies('^2.0.0')).toBe(false);
    expect(satisfies('>=2.0.0')).toBe(false);
  });

  it('reads a conjunction of constraints', () => {
    expect(satisfies('>=1.0.0 <2.0.0')).toBe(true);
    expect(satisfies('>=1.0.0 <1.0.0')).toBe(false);
  });

  it('keeps a tilde inside the minor line', () => {
    expect(satisfies('~1.0.0', '1.0.4')).toBe(true);
    expect(satisfies('~0.9.0')).toBe(false);
  });

  it('treats a bare version as exact', () => {
    expect(satisfies(EXTENSION_SDK_VERSION)).toBe(true);
    expect(satisfies('1.0.1')).toBe(false);
  });

  it('accepts a wildcard', () => {
    expect(satisfies('*')).toBe(true);
  });

  it('reads the shorthands an author writes', () => {
    expect(satisfies('^1')).toBe(true);
    expect(satisfies('^1.x', '1.5.0')).toBe(true);
    expect(satisfies('1.x')).toBe(true);
    expect(satisfies('1.0.x')).toBe(true);
    expect(satisfies('2.x')).toBe(false);
    expect(satisfies('1.2.x')).toBe(false);
  });

  it('reads a bare or partial version as a line, as npm does', () => {
    expect(satisfies('1', '1.5.0')).toBe(true);
    expect(satisfies('1.2', '1.2.7')).toBe(true);
    expect(satisfies('~1', '1.5.0')).toBe(true);
    expect(satisfies('2', '1.5.0')).toBe(false);
  });

  it('refuses a range it cannot read instead of answering false', () => {
    expect(() => satisfies('latest')).toThrow(/not a version/);
    expect(() => satisfies('')).toThrow(/range is empty/);
  });
});

describe('document versions', () => {
  it('reads the version this build writes', () => {
    expect(documentVersionSupported(CHECK_DOCUMENT_VERSION)).toBe(true);
  });

  it('does not read a version it does not implement', () => {
    expect(documentVersionSupported('arniko.check/2')).toBe(false);
  });
});

describe('the published statement', () => {
  it('names the SDK, the document version and the stable surface', () => {
    const statement = compatibilityStatement();
    expect(statement.sdk).toBe(EXTENSION_SDK_VERSION);
    expect(statement.documentVersion).toBe(CHECK_DOCUMENT_VERSION);
    expect(statement.documentVersions).toContain(CHECK_DOCUMENT_VERSION);
    expect(statement.stable).toContain('plugin.defineCheck');
    expect(statement.stable).toContain('context.files.read');
    expect(statement.experimental.length).toBeGreaterThan(0);
  });
});
