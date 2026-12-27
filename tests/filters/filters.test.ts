/**
 * The finding filters: severity thresholds, rule exclusions, path globs and
 * `.arnikoignore` rules, tested without a CLI or an engine.
 */

import { describe, expect, it } from 'vitest';
import {
  compileFindingFilter,
  engineExcludes,
  filterFindings,
  filterSummary,
  findingPasses,
  hasFilters,
  parseIgnoreFile,
  severityThreshold,
} from '../../src/filters/index.js';

const findings = [
  { ruleId: 'arniko.command-injection.python', severity: 'high', file: 'src/app.py' },
  { ruleId: 'arniko.weak-crypto.python', severity: 'low', file: 'src/util.py' },
  { ruleId: 'arniko.sql-injection.python', severity: 'critical', file: 'tests/test_app.py' },
  { ruleId: 'arniko.path-traversal.python', severity: 'medium', file: 'src\\win\\path.py' },
  { ruleId: 'dependency.cve', severity: 'high', file: null },
];

describe('severityThreshold', () => {
  it('reads the five levels and the three engine names', () => {
    expect(severityThreshold('critical')).toBe('critical');
    expect(severityThreshold('HIGH')).toBe('high');
    expect(severityThreshold('ERROR')).toBe('high');
    expect(severityThreshold('warning')).toBe('medium');
    expect(severityThreshold('INFO')).toBe('info');
  });

  it('refuses a name it does not know, naming the ones it accepts', () => {
    expect(() => severityThreshold('urgent')).toThrow(/critical, high, medium, low, info/);
  });
});

describe('parseIgnoreFile', () => {
  it('reads patterns, comments, negation, anchors and directory rules', () => {
    const rules = parseIgnoreFile('# comment\n\nbuild/\n/root.txt\n!build/keep.txt\n*.min.js\n');
    expect(rules.map((rule) => [rule.pattern, rule.negated])).toEqual([
      ['build/**', false],
      ['root.txt', false],
      ['build/keep.txt', true],
      ['*.min.js', false],
    ]);
  });

  it('refuses a pattern it cannot compile', () => {
    expect(() => parseIgnoreFile('[unclosed\n')).toThrow(/unclosed/);
  });
});

describe('findingPasses', () => {
  it('keeps everything when no filter is set', () => {
    const filter = compileFindingFilter();
    expect(hasFilters(filter)).toBe(false);
    expect(filterFindings(findings, filter).removed).toBe(0);
  });

  it('drops findings below the severity threshold', () => {
    const filter = compileFindingFilter({ severity: 'high' });
    expect(filterFindings(findings, filter).kept.map((finding) => finding.ruleId)).toEqual([
      'arniko.command-injection.python',
      'arniko.sql-injection.python',
      'dependency.cve',
    ]);
  });

  it('drops findings from an excluded rule, by full id or suffix', () => {
    const exact = compileFindingFilter({ excludeRules: ['arniko.weak-crypto.python'] });
    expect(findingPasses(findings[1]!, exact)).toBe(false);
    expect(findingPasses(findings[0]!, exact)).toBe(true);
    const suffix = compileFindingFilter({ excludeRules: ['weak-crypto.python'] });
    expect(findingPasses(findings[1]!, suffix)).toBe(false);
  });

  it('applies include and exclude globs to relative paths with either separator', () => {
    const include = compileFindingFilter({ include: ['src/**'] });
    expect(filterFindings(findings, include).kept.map((finding) => finding.file)).toEqual([
      'src/app.py',
      'src/util.py',
      'src\\win\\path.py',
    ]);
    const exclude = compileFindingFilter({ exclude: ['tests/**', '*.py'] });
    expect(filterFindings(findings, exclude).kept.map((finding) => finding.ruleId)).toEqual(['dependency.cve']);
  });

  it('applies .arnikoignore rules in order, with the last match winning', () => {
    const ignore = parseIgnoreFile('tests/\n!tests/test_app.py\n');
    const filter = compileFindingFilter({ ignore });
    expect(findingPasses(findings[2]!, filter)).toBe(true);
    const ignored = compileFindingFilter({ ignore: parseIgnoreFile('tests/\n') });
    expect(findingPasses(findings[2]!, ignored)).toBe(false);
  });

  it('keeps a finding with no file unless an include pattern was given', () => {
    const exclude = compileFindingFilter({ exclude: ['**'] });
    expect(findingPasses(findings[4]!, exclude)).toBe(true);
    const include = compileFindingFilter({ include: ['src/**'] });
    expect(findingPasses(findings[4]!, include)).toBe(false);
  });
});

describe('engineExcludes and filterSummary', () => {
  it('passes plain excludes and non-negated ignore rules to the engine', () => {
    const filter = compileFindingFilter({
      exclude: ['vendor/**'],
      ignore: parseIgnoreFile('build/\n!build/keep.txt\n'),
    });
    expect(engineExcludes(filter)).toEqual(['vendor/**', 'build/**']);
  });

  it('names the filters that removed findings', () => {
    const filter = compileFindingFilter({
      severity: 'high',
      excludeRules: ['arniko.weak-crypto.python'],
      exclude: ['tests/**'],
      ignore: parseIgnoreFile('build/\n'),
    });
    expect(filterSummary(filter, 2)).toBe(
      'Filtered 2 findings by --severity high, --exclude-rule arniko.weak-crypto.python, --exclude tests/**, .arnikoignore.'
    );
  });
});
