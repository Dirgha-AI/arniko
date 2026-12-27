/**
 * The test and fixture path filter.
 *
 * A repository's tests hold deliberately broken code — fake credentials, sample
 * keys, vulnerable snippets copied from documentation — and a finding in one of
 * those files is about the fixture, not the program the repository ships. The
 * filter reads the path only, so the cases that matter are the two edges: a
 * real test path must be caught, and a production file whose name merely ends
 * in the letters `test` (`contest.ts`, `latest.ts`) must not be.
 */

import { describe, expect, it } from 'vitest';
import {
  excludeTestPathFindings,
  isTestPath,
  TEST_PATH_EXCLUSION,
  type TestPathCandidate,
} from '../../src/triage/index.js';

describe('isTestPath', () => {
  const TEST_PATHS = [
    ['tests/app.test.ts', 'a tests/ directory'],
    ['src/__tests__/client.ts', 'a __tests__/ directory'],
    ['spec/models/user_spec.rb', 'a spec/ directory'],
    ['test/fixtures/secret.env', 'a test/ directory'],
    ['fixtures/credentials.json', 'a fixtures/ directory'],
    ['testdata/sample.pem', 'a testdata/ directory'],
    ['pkg/testing/helper.go', 'a testing/ directory'],
    ['httpclient5-testing/src/main/java/org/apache/hc/client5/testing/RandomHandler.java', 'a hyphenated -testing directory'],
    ['test_old/run.php', 'a test_old/ directory'],
    ['test-CA/ca.pem', 'a test-CA/ directory'],
    ['src/test/java/com/example/App.java', 'a Maven src/test/java tree'],
    ['src/main/java/com/example/AppTest.java', 'a *Test.java class'],
    ['src/main/java/com/example/AppTests.java', 'a *Tests.java class'],
    ['src/foo_test.go', 'a *_test.go file'],
    ['src/foo.test.ts', 'a *.test.ts file'],
    ['src/App.test.tsx', 'a *.test.tsx file'],
    ['src/App.spec.jsx', 'a *.spec.jsx file'],
    ['src/main/java/com/example/ITest.java', 'an ITest.java class'],
    ['src/main/java/com/example/Test.java', 'a Test.java class'],
    ['src/foo.spec.ts', 'a *.spec.ts file'],
    ['src/foo_spec.rb', 'a *_spec.rb file'],
    ['test_helpers.py', 'a test_* file'],
    ['test-helper.js', 'a test-* file'],
    ['src/test.ts', 'a file named test.ts'],
  ] as const;

  it.each(TEST_PATHS)('matches %s (%s)', (file) => {
    expect(isTestPath(file)).toBe(true);
  });

  const PRODUCTION_PATHS = [
    'src/app.ts',
    'src/contest.ts',
    'src/latest.ts',
    'src/attestation.ts',
    'src/testing_utils.ts',
    'src/inspector.ts',
    'src/spectrum.py',
    'src/Testimony.java',
    'src/manifest.json',
    'src/protest.rb',
    'lib/redis/hash_ring.rb',
    'src/Composer/Util/TlsHelper.php',
    'src/main/java/org/apache/hc/client5/http/impl/auth/NTLMEngineImpl.java',
  ] as const;

  it.each(PRODUCTION_PATHS)('does not match %s', (file) => {
    expect(isTestPath(file)).toBe(false);
  });

  it('normalises Windows separators and a leading ./', () => {
    expect(isTestPath('tests\\unit\\app.test.ts')).toBe(true);
    expect(isTestPath('./src/app.ts')).toBe(false);
  });
});

describe('excludeTestPathFindings', () => {
  const findings: Array<TestPathCandidate & { file: string; rule: string }> = [
    { file: 'src/app.ts', rule: 'arniko.secret.github-token' },
    { file: 'tests/fixtures/token.env', rule: 'arniko.secret.github-token' },
    { file: 'src/main/java/com/example/AppTest.java', rule: 'arniko.weak-random.java' },
  ];

  it('marks a test-path finding as excluded by the test-path rule', () => {
    const out = excludeTestPathFindings(findings);
    expect(out[0]).not.toHaveProperty('exclusion');
    expect(out[1]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: TEST_PATH_EXCLUSION });
    expect(out[2]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: TEST_PATH_EXCLUSION });
  });

  it('does not mutate the findings it was given', () => {
    const input = findings.map((finding) => ({ ...finding }));
    excludeTestPathFindings(input);
    expect(input[1]).not.toHaveProperty('exclusion');
  });

  it('keeps an exclusion another rule already set', () => {
    const existing = { kind: 'exclusion_rule', ref: 'policy-rule-1' };
    const out = excludeTestPathFindings([{ file: 'tests/app.test.ts', exclusion: existing }]);
    expect(out[0]?.exclusion).toEqual(existing);
  });

  it('judges every finding when includeTests is set', () => {
    const out = excludeTestPathFindings(findings, true);
    expect(out).toBe(findings);
    expect(out[1]).not.toHaveProperty('exclusion');
  });
});
