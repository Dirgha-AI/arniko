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

import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  excludeTestPathFindings,
  isTestPath,
  TEST_PATH_EXCLUSION,
  type TestPathCandidate,
} from '../../src/triage/index.js';

const FIXTURE_ROOT = fileURLToPath(new URL('../fixtures/triage/test-fixtures/', import.meta.url));

function fixtureFiles(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    const rel = prefix ? `${prefix}/${entry}` : entry;
    if (statSync(path).isDirectory()) out.push(...fixtureFiles(path, rel));
    else out.push(rel);
  }
  return out;
}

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
    ['src/user.fixture.ts', 'a *.fixture.ts file'],
    ['src/user.fixtures.json', 'a *.fixtures.json file'],
    ['src/api.mock.ts', 'a *.mock.ts file'],
    ['src/api.stub.js', 'a *.stub.js file'],
    ['src/__mocks__/api.ts', 'a __mocks__/ directory'],
    ['mocks/server.ts', 'a mocks/ directory'],
    ['src/__snapshots__/app.test.ts.snap', 'a __snapshots__/ directory'],
    ['src/app.test.ts.snap', 'a *.snap snapshot file'],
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
    'src/mock.ts',
    'src/fixture.ts',
    'src/fixtures.ts',
    'src/snapshot.ts',
    'src/mockingbird.ts',
  ] as const;

  it.each(PRODUCTION_PATHS)('does not match %s', (file) => {
    expect(isTestPath(file)).toBe(false);
  });

  it('normalises Windows separators and a leading ./', () => {
    expect(isTestPath('tests\\unit\\app.test.ts')).toBe(true);
    expect(isTestPath('./src/app.ts')).toBe(false);
  });

  it('matches every file in the test-fixtures corpus', () => {
    const files = fixtureFiles(FIXTURE_ROOT);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) expect(isTestPath(file), file).toBe(true);
  });
});

describe('excludeTestPathFindings', () => {
  const findings: Array<TestPathCandidate & { file: string; rule: string }> = [
    { file: 'src/app.ts', rule: 'arniko.secret.github-token' },
    { file: 'tests/fixtures/token.env', rule: 'arniko.secret.github-token' },
    { file: 'src/main/java/com/example/AppTest.java', rule: 'arniko.weak-random.java' },
    { file: 'src/user.fixture.ts', rule: 'arniko.secret.gcp-api-key' },
  ];

  it('marks a test-path finding as excluded by the test-path rule', () => {
    const out = excludeTestPathFindings(findings);
    expect(out[0]).not.toHaveProperty('exclusion');
    expect(out[1]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: TEST_PATH_EXCLUSION });
    expect(out[2]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: TEST_PATH_EXCLUSION });
    expect(out[3]?.exclusion).toEqual({ kind: 'exclusion_rule', ref: TEST_PATH_EXCLUSION });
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
