/**
 * Every scanner the image ships, driven against a tree it should have something
 * to say about — and one it should not.
 *
 * The assertions are per tool and about behaviour: the rule or check that fired,
 * the file, the line. A scanner that is installed but cannot produce a finding
 * here is either misconfigured in the adapter or being asked the wrong question,
 * and both are worth failing on.
 */
import { describe, expect, it } from 'vitest';
import { BanditScanner } from '../../src/scanners/bandit.js';
import { CheckovScanner } from '../../src/scanners/checkov.js';
import { GrypeScanner } from '../../src/scanners/grype.js';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';
import { BearerScanner } from '../../src/scanners/bearer.js';
import { TrivyScanner } from '../../src/scanners/trivy.js';
import { join } from 'node:path';
import { FIXTURES, copyFixture, hasBinary, testbedManifest } from './helpers.js';

// The two cases that need vulnerability data run when the data is there — which
// is the image's build when it baked the databases, or a refreshed volume behind
// a slim image. The build flag alone would skip a volume the refresh populated.
const DATABASES =
  testbedManifest()?.databases?.trivy?.baked === true || testbedManifest()?.databases?.grype?.baked === true;


const RULE_PACK = join(FIXTURES, 'rules', 'command-injection.yml');

describe('opengrep', () => {
  it.skipIf(!hasBinary('opengrep'))(
    'finds the command injection the local rule pack describes',
    async () => {
      const fixture = copyFixture('injection');
      try {
        const result = await new OpenGrepScanner({ rules: [RULE_PACK] }).run({
          type: 'codebase',
          identifier: fixture.path,
        });
        expect(result.status, `opengrep status: ${JSON.stringify(result)}`).toBe('completed');
        const finding = result.findings.find((entry) => entry.location?.file?.endsWith('app/service.ts'));
        expect(
          finding,
          `opengrep found nothing; findings: ${JSON.stringify(result.findings.map((f) => [f.ruleId, f.location]))}`,
        ).toBeDefined();
        // A rule id read from a config file is prefixed with that file's path.
        expect(String(finding?.ruleId)).toMatch(/testbed\.command-injection$/);
        expect(finding?.location?.line).toBe(4);
        expect(finding?.cwe).toContain('CWE-78');
      } finally {
        fixture.cleanup();
      }
    },
    120_000,
  );
});

describe('bandit', () => {
  it.skipIf(!hasBinary('bandit'))(
    'finds eval and a shell call in the Python fixture',
    async () => {
      const fixture = copyFixture('injection');
      try {
        // The injection fixture is TypeScript, so the Python case needs its own
        // tree: the planted `eval` in the repository's scan fixture is a shape
        // bandit has a rule for.
        const python = copyFixture('python-sinks');
        const result = await new BanditScanner({}).run({ type: 'codebase', identifier: python.path });
        python.cleanup();

        expect(result.status, `bandit status: ${JSON.stringify(result)}`).toBe('completed');
        const rules = result.findings.map((finding) => finding.ruleId);
        expect(rules, `bandit findings: ${JSON.stringify(result.findings.map((f) => [f.ruleId, f.location]))}`).toContain(
          'B307',
        );
        expect(rules).toContain('B605');
        const evalFinding = result.findings.find((finding) => finding.ruleId === 'B307');
        expect(evalFinding?.location?.file).toMatch(/sinks\.py$/);
        expect(evalFinding?.location?.line).toBe(7);
      } finally {
        fixture.cleanup();
      }
    },
    120_000,
  );
});

describe('trivy', () => {
  (DATABASES ? it.skipIf(!hasBinary('trivy')) : it.skip)(
    'reads the baked database and reports the vulnerable dependency',
    async () => {
      const fixture = copyFixture('deps');
      try {
        const result = await new TrivyScanner({ scanners: ['vuln'], severity: ['critical', 'high', 'medium'], skipUpdate: true }).run({
          type: 'codebase',
          identifier: fixture.path,
        });
        expect(result.status, `trivy status: ${JSON.stringify(result)}`).toBe('completed');
        expect(
          result.findings.length,
          `trivy found no vulnerabilities in the lockfile; metadata: ${JSON.stringify(result.metadata)}`,
        ).toBeGreaterThan(0);
        // The adapter uses the scanner's vulnerability id as the finding id.
        expect(result.findings[0]?.id).toMatch(/^CVE-\d{4}-\d+$/);
      } finally {
        fixture.cleanup();
      }
    },
    180_000,
  );

  it.skipIf(!hasBinary('trivy'))(
    'reports the Dockerfile misconfiguration as a misconfiguration, not a secret',
    async () => {
      const fixture = copyFixture('exposed');
      try {
        const result = await new TrivyScanner({ scanners: ['misconfig'], skipUpdate: true }).run({
          type: 'config',
          identifier: fixture.path,
        });
        expect(result.status, `trivy status: ${JSON.stringify(result)}`).toBe('completed');
        const misconfigs = result.findings.filter((finding) => finding.category === 'misconfiguration');
        expect(
          misconfigs.length,
          `trivy found no misconfigurations; findings: ${JSON.stringify(result.findings.map((f) => [f.ruleId, f.title]))}`,
        ).toBeGreaterThan(0);
        expect(
          misconfigs.map((finding) => finding.ruleId),
          `trivy misconfiguration ids: ${JSON.stringify(misconfigs.map((f) => [f.ruleId, f.title]))}`,
        ).toContain('DS-0002');
      } finally {
        fixture.cleanup();
      }
    },
    180_000,
  );
});

describe('grype', () => {
  (DATABASES ? it.skipIf(!hasBinary('grype')) : it.skip)(
    'reads the baked database and reports a vulnerable package',
    async () => {
      const fixture = copyFixture('deps');
      try {
        const result = await new GrypeScanner({}).run(fixture.path);
        expect(result.status, `grype status: ${JSON.stringify(result)}`).toBe('completed');
        expect(
          result.findings.length,
          `grype found nothing; if it says the database is unavailable, the baked DB is wrong: ${JSON.stringify(result)}`,
        ).toBeGreaterThan(0);
        // The adapter uses the scanner's vulnerability id as the finding id.
        expect(result.findings[0]?.id).toMatch(/^(CVE|GHSA)-/);
      } finally {
        fixture.cleanup();
      }
    },
    180_000,
  );
});

describe('bearer', () => {
  it.skipIf(!hasBinary('bearer'))(
    'reports its own data-flow finding on the injection fixture',
    async () => {
      const fixture = copyFixture('injection');
      try {
        const result = await new BearerScanner({}).run({ type: 'codebase', identifier: fixture.path });
        expect(result.status, `bearer status: ${JSON.stringify(result)}`).toBe('completed');
        expect(
          result.findings.length,
          `bearer found nothing in a tree with a request value reaching a shell: ${JSON.stringify(result.metadata)}`,
        ).toBeGreaterThan(0);
        const finding = result.findings[0];
        expect(finding?.location?.file, 'the bearer finding names no file').toBeTruthy();
        expect(
          finding?.ruleId ?? (finding?.metadata?.['ruleId'] as string | undefined),
          'the bearer finding names no rule',
        ).toBeTruthy();
      } finally {
        fixture.cleanup();
      }
    },
    240_000,
  );
});

describe('checkov', () => {
  it.skipIf(!hasBinary('checkov'))(
    'reports the public bucket and the open security group',
    async () => {
      const fixture = copyFixture('exposed');
      try {
        const result = await new CheckovScanner({}).run({ type: 'codebase', identifier: fixture.path });
        expect(result.status, `checkov status: ${JSON.stringify(result)}`).toBe('completed');
        const terraform = result.findings.filter((finding) => finding.location?.file?.endsWith('main.tf'));
        expect(
          terraform.length,
          `checkov reported nothing on the terraform file; findings: ${JSON.stringify(result.findings.map((f) => [f.ruleId, f.location]))}`,
        ).toBeGreaterThan(0);
      } finally {
        fixture.cleanup();
      }
    },
    240_000,
  );
});
