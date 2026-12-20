/**
 * Fixture corpus for triage: a multi-tool scan of one small repository.
 *
 * Each finding carries `metadata.marker` so a test can name it after sorting
 * without relying on its position. The markers are inert: no fingerprint recipe
 * reads them.
 */

import type { TriageFinding } from '../../src/triage/index.js';

export function finding(overrides: Partial<TriageFinding> & { tool: string; title: string }): TriageFinding {
  return {
    description: `${overrides.title} description`,
    message: `${overrides.title}: ${overrides.title} description`,
    severity: 'medium',
    ...overrides,
  };
}

function marked(marker: string, entry: TriageFinding): TriageFinding {
  return { ...entry, metadata: { ...(entry.metadata ?? {}), marker } };
}

/** Twenty-six findings, six tools, five classes. */
export function corpus(): TriageFinding[] {
  return [
    // One package CVE, reported by two tools at one place, and elsewhere.
    marked('lodash-trivy', finding({
      tool: 'trivy', title: 'lodash prototype pollution', ruleId: 'CVE-2020-8203',
      file: 'package-lock.json', line: 100, severity: 'high',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2020-8203' },
    })),
    marked('lodash-grype', finding({
      tool: 'grype', title: 'lodash prototype pollution', ruleId: 'CVE-2020-8203',
      file: 'package-lock.json', line: 100, severity: 'medium',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2020-8203' },
    })),
    marked('lodash-trivy-web', finding({
      tool: 'trivy', title: 'lodash prototype pollution', ruleId: 'CVE-2020-8203',
      file: 'web/package-lock.json', line: 42, severity: 'high',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2020-8203' },
    })),
    marked('lodash-other-cve', finding({
      tool: 'grype', title: 'lodash command injection', ruleId: 'CVE-2021-23337',
      file: 'package-lock.json', line: 120, severity: 'high',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2021-23337' },
    })),

    // One SQL injection, two engines.
    marked('sqli-opengrep', finding({
      tool: 'opengrep', title: 'SQL injection', ruleId: 'python.lang.security.sqli',
      file: 'src/db.ts', line: 10, cwe: 'CWE-89', severity: 'high',
      evidence: 'cursor.execute("SELECT * FROM t WHERE id = %s" % id)',
    })),
    marked('sqli-bandit', finding({
      tool: 'bandit', title: 'SQL injection', ruleId: 'B608',
      file: 'src/db.ts', line: 10, cwe: 'CWE-89', severity: 'medium',
      evidence: 'cursor.execute("SELECT * FROM t WHERE id = %s" % id)',
    })),
    marked('sqli-elsewhere', finding({
      tool: 'opengrep', title: 'SQL injection', ruleId: 'python.lang.security.sqli',
      file: 'src/other.ts', line: 20, cwe: 'CWE-89', severity: 'high',
      evidence: 'db.raw(userInput)',
    })),

    // One credential: three sightings, two tools, two files.
    marked('aws-gitleaks', finding({
      tool: 'gitleaks', title: 'AWS access key', ruleId: 'aws-access-token',
      file: 'config/prod.env', line: 3, severity: 'critical',
      metadata: { secretHash: 'sha256:aaaa', secretType: 'AWS' },
    })),
    marked('aws-trufflehog', finding({
      tool: 'trufflehog', title: 'AWS access key', ruleId: 'AWS',
      file: 'config/prod.env', line: 3, severity: 'high',
      metadata: { secretHash: 'sha256:aaaa', secretType: 'AWS' },
    })),
    marked('aws-gitleaks-again', finding({
      tool: 'gitleaks', title: 'AWS access key', ruleId: 'aws-access-token',
      file: 'config/prod.env', line: 3, severity: 'critical',
      metadata: { secretHash: 'sha256:aaaa', secretType: 'AWS' },
    })),
    marked('aws-backup', finding({
      tool: 'gitleaks', title: 'AWS access key', ruleId: 'aws-access-token',
      file: 'backup/prod.env', line: 7, severity: 'critical',
      metadata: { secretHash: 'sha256:aaaa', secretType: 'AWS' },
    })),

    // One bucket, three checks.
    marked('s3-checkov', finding({
      tool: 'checkov', title: 'S3 bucket public', ruleId: 'CKV_AWS_20',
      file: 'infra/s3.tf', line: 12, severity: 'high',
      metadata: { resource: 'aws_s3_bucket.data' },
    })),
    marked('s3-arniko', finding({
      tool: 'arniko-iac', title: 'S3 bucket public', ruleId: 'arniko.aws.s3.public',
      file: 'infra/s3.tf', line: 12, severity: 'high',
      metadata: { resource: 'aws_s3_bucket.data' },
    })),
    marked('s3-checkov-other', finding({
      tool: 'checkov', title: 'S3 bucket public', ruleId: 'CKV_AWS_20',
      file: 'infra/other.tf', line: 3, severity: 'high',
      metadata: { resource: 'aws_s3_bucket.data' },
    })),

    // One SBOM component, two generators, two files.
    marked('foo-syft', finding({
      tool: 'syft', title: 'GPL component', ruleId: 'license:GPL-3.0',
      file: 'sbom.cdx.json', line: 1, category: 'license', severity: 'low',
      metadata: { purl: 'pkg:npm/foo@1.0.0', license: 'GPL-3.0' },
    })),
    marked('foo-cdxgen', finding({
      tool: 'cdxgen', title: 'GPL component', ruleId: 'license:GPL-3.0',
      file: 'sbom.cdx.json', line: 1, category: 'license', severity: 'low',
      metadata: { purl: 'pkg:npm/foo@1.0.0', license: 'GPL-3.0' },
    })),
    marked('foo-syft-other', finding({
      tool: 'syft', title: 'GPL component', ruleId: 'license:GPL-3.0',
      file: 'other.cdx.json', line: 1, category: 'license', severity: 'low',
      metadata: { purl: 'pkg:npm/foo@1.0.0', license: 'GPL-3.0' },
    })),

    // Distinct neighbours: nothing here may merge with the groups above.
    marked('lodash-second-cve', finding({
      tool: 'trivy', title: 'lodash ReDoS', ruleId: 'CVE-2019-10744',
      file: 'package-lock.json', line: 200, severity: 'medium',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2019-10744' },
    })),
    marked('assert-bandit', finding({
      tool: 'bandit', title: 'assert used', ruleId: 'B101',
      file: 'src/test_asserts.py', line: 5, severity: 'low', evidence: 'assert x == 1',
    })),
    marked('generic-secret', finding({
      tool: 'arniko-secrets', title: 'Generic API key', ruleId: 'generic-api-key',
      file: 'src/config.ts', line: 44, severity: 'high',
      metadata: { secretHash: 'sha256:bbbb', secretType: 'generic' },
    })),
    marked('s3-other-resource', finding({
      tool: 'checkov', title: 'S3 bucket public', ruleId: 'CKV_AWS_20',
      file: 'infra/s3.tf', line: 40, severity: 'high',
      metadata: { resource: 'aws_s3_bucket.logs' },
    })),
    marked('eval-opengrep', finding({
      tool: 'opengrep', title: 'eval of input', ruleId: 'python.lang.security.audit.eval',
      file: 'src/eval.ts', line: 7, severity: 'high', evidence: 'eval(request.args["q"])',
    })),
    marked('lodash-lowercase-rule', finding({
      tool: 'trivy', title: 'lodash prototype pollution', ruleId: 'cve-2020-8203',
      file: 'package-lock.json', line: 100, severity: 'high',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2020-8203' },
    })),
    marked('lodash-newer-version', finding({
      tool: 'grype', title: 'lodash prototype pollution', ruleId: 'CVE-2020-8203',
      file: 'package-lock.json', line: 100, severity: 'high',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.21', cve: 'CVE-2020-8203' },
    })),
    marked('xss-with-v4', finding({
      tool: 'opengrep', title: 'DOM XSS', ruleId: 'js.xss',
      file: 'src/xss.ts', line: 9,
      severity: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    })),
    marked('unlabelled', finding({
      tool: 'bandit', title: 'odd finding', ruleId: 'B999',
      file: 'src/unknown.py', line: 1, severity: 'purple',
    })),

    // The same issues again, as a second engine pass or a second tool emits them.
    marked('sqli-bandit-again', finding({
      tool: 'bandit', title: 'SQL injection', ruleId: 'B608',
      file: 'src/db.ts', line: 10, cwe: 'CWE-89', severity: 'medium',
      evidence: 'cursor.execute("SELECT * FROM t WHERE id = %s" % id)',
    })),
    marked('s3-checkov-again', finding({
      tool: 'checkov', title: 'S3 bucket public', ruleId: 'CKV_AWS_20',
      file: 'infra/s3.tf', line: 12, severity: 'high',
      metadata: { resource: 'aws_s3_bucket.data' },
    })),
    marked('eval-semgrep', finding({
      tool: 'semgrep', title: 'eval of input', ruleId: 'python.lang.security.audit.eval',
      file: 'src/eval.ts', line: 7, severity: 'high', evidence: 'eval(request.args["q"])',
    })),
    marked('assert-bandit-again', finding({
      tool: 'bandit', title: 'assert used', ruleId: 'B101',
      file: 'src/test_asserts.py', line: 5, severity: 'low', evidence: 'assert x == 1',
    })),
    marked('lodash-grype-web', finding({
      tool: 'grype', title: 'lodash prototype pollution', ruleId: 'CVE-2020-8203',
      file: 'web/package-lock.json', line: 42, severity: 'medium',
      metadata: { pkgName: 'lodash', pkgVersion: '4.17.20', cve: 'CVE-2020-8203' },
    })),
    marked('generic-secret-again', finding({
      tool: 'arniko-secrets', title: 'Generic API key', ruleId: 'generic-api-key',
      file: 'src/config.ts', line: 44, severity: 'high',
      metadata: { secretHash: 'sha256:bbbb', secretType: 'generic' },
    })),
  ];
}

/** A finding by its marker, for assertions that should not depend on order. */
export function byMarker(findings: TriageFinding[], marker: string): TriageFinding {
  const found = findings.find((entry) => entry.metadata?.['marker'] === marker);
  if (!found) throw new Error(`no finding marked ${marker}`);
  return found;
}
