/**
 * Test and fixture paths.
 *
 * A repository's tests hold deliberately broken code: fake credentials, sample
 * keys, vulnerable snippets copied from documentation. A finding in one of
 * those files is about the fixture, not about the program the repository
 * ships, and reporting it beside production findings is how a scan's precision
 * drops without a single wrong edge in the graph.
 *
 * The rule reads the path, not the content:
 *
 * - a directory named `test`, `tests`, `__tests__`, `spec`, `specs`,
 *   `testdata`, `fixtures`, `__fixtures__`, `__mocks__`, `mocks`,
 *   `__snapshots__`, `testing`, `test_old` or `test-ca`, or one with a test
 *   word as a hyphen/underscore/dot-separated part (`httpclient5-testing`,
 *   `test-CA`, `test_old`, `_fixture`);
 * - a file named `test_*`, `*_test.*`, `*.test.*`, `*.spec.*`, `*_spec.*`,
 *   `*.fixture.*`, `*.fixtures.*`, `*.mock.*`, `*.mocks.*`, `*.stub.*`,
 *   `*.stubs.*`, `*.snap`, or `*Test.java` / `*Test.php` / `*Test.rb` /
 *   `*Test.py` / `*Test.cs` and the other modelled languages' test suffixes.
 *
 * The fixture, mock, stub and snapshot forms are the rubric v1.1 test-fixture
 * rule: a test that checks a key is stripped from a bundle is test code too.
 *
 * It is deliberately conservative — a directory called `test` anywhere in the
 * path — and a repository that keeps production code in one can turn it off
 * with `--include-tests`.
 */

/** The exclusion ref a finding in a test or fixture path carries. */
export const TEST_PATH_EXCLUSION = 'test-path';

const TEST_DIRS = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '__specs__',
  'testdata',
  'test-data',
  'fixtures',
  '__fixtures__',
  '__mocks__',
  'mocks',
  '__snapshots__',
  'testing',
  'test_old',
  'test-ca',
]);

const TEST_DIR_PART = /(?:^|[-_.])(?:test|tests|spec|specs|fixtures?|testing)(?:$|[-_.])/;

const TEST_FILE_EXT = '(?:java|php|rb|py|js|jsx|ts|tsx|go|cs|kt|scala|swift|rs|c|cc|cpp|h)';
const TEST_FILE_BOUNDARY = new RegExp(`(?:^|[._-])(?:test|tests|spec|specs)\\.${TEST_FILE_EXT}$`);
const TEST_FILE_CAMEL = new RegExp(`(?:^|[A-Za-z0-9])(?:Test|Tests|Spec|Specs)\\.${TEST_FILE_EXT}$`);
const FIXTURE_FILE = /\.(?:fixtures?|mocks?|stubs?)\.[^.]+$/i;
const SNAPSHOT_FILE = /\.snap$/i;

/** A finding that carries a file path and may already be excluded. */
export interface TestPathCandidate {
  file?: string;
  exclusion?: unknown;
}

/**
 * Mark findings in test or fixture paths as excluded by the `test-path` rule.
 *
 * The finding stays in the document as `not_applicable` with the exclusion
 * named, so the count is visible; `includeTests` judges it like any other
 * finding. A finding another rule already excluded keeps that exclusion.
 */
export function excludeTestPathFindings<T extends TestPathCandidate>(findings: T[], includeTests = false): T[] {
  if (includeTests) return findings;
  return findings.map((finding) =>
    finding.exclusion || !isTestPath(finding.file ?? '')
      ? finding
      : { ...finding, exclusion: { kind: 'exclusion_rule' as const, ref: TEST_PATH_EXCLUSION } },
  );
}

/** True when a repository-relative path names a test or fixture file. */
export function isTestPath(file: string): boolean {
  const normalised = file.replace(/\\/g, '/').replace(/^\.\//, '');
  const parts = normalised.split('/').filter(Boolean);
  if (parts.length === 0) return false;
  const name = parts[parts.length - 1] ?? '';
  for (const dir of parts.slice(0, -1)) {
    const lower = dir.toLowerCase();
    if (TEST_DIRS.has(lower)) return true;
    if (TEST_DIR_PART.test(lower)) return true;
  }
  const lowerName = name.toLowerCase();
  if (lowerName.startsWith('test_') || lowerName.startsWith('test-')) return true;
  if (/_(?:test|spec)s?\.[^.]+$/.test(lowerName)) return true;
  if (/\.(?:test|spec)s?\.[^.]+$/.test(lowerName)) return true;
  if (FIXTURE_FILE.test(lowerName)) return true;
  if (SNAPSHOT_FILE.test(lowerName)) return true;
  if (TEST_FILE_BOUNDARY.test(lowerName)) return true;
  const camelName = name.replace(/\.[^.]+$/, (ext) => ext.toLowerCase());
  if (TEST_FILE_CAMEL.test(camelName)) return true;
  return false;
}
