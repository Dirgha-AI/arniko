/**
 * Range evaluation: the affected set is a union of intervals, and the tests that
 * matter are the ones a running-flag implementation gets wrong.
 */

import { describe, expect, it } from 'vitest';
import { evaluateRange, fixVersionsFrom, type OsvRange } from '../../src/dependencies/ranges.js';

function range(events: Array<Record<string, string>>, type = 'SEMVER'): OsvRange {
  return { type, events };
}

describe('event intervals', () => {
  it('matches a version between introduced and fixed', () => {
    const result = evaluateRange('npm', range([{ introduced: '1.0.0' }, { fixed: '1.2.3' }]), '1.1.0');
    expect(result.kind).toBe('affected');
  });

  it('does not match a version at or above fixed', () => {
    expect(evaluateRange('npm', range([{ introduced: '1.0.0' }, { fixed: '1.2.3' }]), '1.2.3').kind).toBe('outside');
    expect(evaluateRange('npm', range([{ introduced: '1.0.0' }, { fixed: '1.2.3' }]), '1.3.0').kind).toBe('outside');
  });

  it('treats introduced "0" as affected from the first release', () => {
    expect(evaluateRange('npm', range([{ introduced: '0' }, { fixed: '0.2.1' }]), '0.0.1').kind).toBe('affected');
  });

  /**
   * The case a flag-folding walk reports as affected: the version sits in the gap
   * between two advisory windows, after the first was closed and before the
   * second opened.
   */
  it('reports a version between two windows as outside, not affected', () => {
    const windows = range([
      { introduced: '0' },
      { fixed: '1.2.3' },
      { introduced: '2.0.0' },
      { fixed: '2.4.1' },
    ]);
    expect(evaluateRange('npm', windows, '1.5.0').kind).toBe('outside');
    expect(evaluateRange('npm', windows, '2.2.0').kind).toBe('affected');
    expect(evaluateRange('npm', windows, '2.5.0').kind).toBe('outside');
    expect(evaluateRange('crates.io', windows, '1.0.0').kind).toBe('affected');
  });

  it('honours last_affected as an inclusive upper bound', () => {
    const inclusive = range([{ introduced: '1.0.0' }, { last_affected: '1.4.2' }]);
    expect(evaluateRange('npm', inclusive, '1.4.2').kind).toBe('affected');
    expect(evaluateRange('npm', inclusive, '1.4.3').kind).toBe('outside');
  });

  it('treats an unterminated interval as running to the end of the line', () => {
    expect(evaluateRange('npm', range([{ introduced: '2.0.0' }]), '99.0.0').kind).toBe('affected');
    expect(evaluateRange('npm', range([{ introduced: '2.0.0' }]), '1.9.9').kind).toBe('outside');
  });

  it('reads an ECOSYSTEM range with the ecosystem’s own order', () => {
    const pep = range([{ introduced: '0' }, { fixed: '2.32.4' }], 'ECOSYSTEM');
    expect(evaluateRange('PyPI', pep, '2.19.0').kind).toBe('affected');
    expect(evaluateRange('PyPI', pep, '2.32.4').kind).toBe('outside');
  });

  it('reports a range type it cannot order instead of answering "outside"', () => {
    const result = evaluateRange('npm', range([{ introduced: '0' }], 'GIT'), '1.0.0');
    expect(result.kind).toBe('unsupported');
  });

  it('reports an unreadable version rather than deciding it', () => {
    const result = evaluateRange('npm', range([{ introduced: '1.0.0' }, { fixed: '2.0.0' }]), 'release-candidate');
    expect(result.kind).toBe('unparseable');
  });

  it('reports the fix a window records', () => {
    const result = evaluateRange('npm', range([{ introduced: '1.0.0' }, { fixed: '1.2.3' }]), '1.1.0');
    expect(result.kind === 'affected' && result.window.fixed).toEqual(['1.2.3']);
    expect(result.kind === 'affected' && result.window.introduced).toBe('1.0.0');
  });
});

describe('fix versions', () => {
  it('collects only fixes above the installed version', () => {
    const multi = range([
      { introduced: '0.6.3' },
      { fixed: '0.6.14' },
      { introduced: '1.0.0' },
      { fixed: '1.6.1' },
    ]);
    expect(fixVersionsFrom('crates.io', multi, '1.6.0')).toEqual(['1.6.1']);
    expect(fixVersionsFrom('crates.io', multi, '0.6.10')).toEqual(['0.6.14', '1.6.1']);
  });

  it('orders a fix written without the version prefix a package uses', () => {
    // Go advisory ranges write `0.3.7` where the module is `v0.3.7`.
    expect(fixVersionsFrom('Go', range([{ introduced: '0' }, { fixed: '0.3.7' }]), 'v0.3.0')).toEqual(['0.3.7']);
  });
});

describe('a range the schema does not allow to be read', () => {
  it('reports a range that closes before it opens rather than answering "outside"', () => {
    const result = evaluateRange('npm', range([{ fixed: '1.2.3' }]), '1.0.0');
    expect(result.kind).toBe('unparseable');
  });

  it('reports a last_affected with no opening event the same way', () => {
    expect(evaluateRange('npm', range([{ last_affected: '1.2.3' }]), '1.0.0').kind).toBe('unparseable');
  });

  it('treats limit as an exclusive upper bound', () => {
    const bounded = range([{ introduced: '0' }, { limit: '1.2.0' }]);
    expect(evaluateRange('npm', bounded, '1.1.0').kind).toBe('affected');
    expect(evaluateRange('npm', bounded, '1.2.0').kind).toBe('outside');
  });
});
