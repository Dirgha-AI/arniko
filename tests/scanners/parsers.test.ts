/**
 * Parser tests against captured real CLI output.
 *
 * Every fixture under `tests/fixtures/output/<tool>/` is the real output of that
 * tool run against a planted-vulnerability tree (`tests/fixtures/scan`, or
 * `tests/fixtures/scan-deps` for the dependency scanner). The exact commands,
 * the binaries' versions and the normalisation applied are recorded in
 * `tests/fixtures/output/CAPTURE.md`; `scripts/capture-scanner-fixtures.mjs`
 * regenerates them. CI needs none of the binaries: these tests feed the captured
 * bytes straight into the adapters' parsers.
 *
 * Every assertion here is on values that change when a parser breaks: the
 * number of findings, and for each one its rule id, file, line, severity and
 * CWE. A parser that returns nothing, or returns findings without a location,
 * fails these tests.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import type { ScanFinding } from '../../src/types/index.js';

const captured = (path: string): string =>
  readFileSync(new URL(`../fixtures/output/${path}`, import.meta.url), 'utf8');

/** The fields every captured finding is asserted on. */
interface Row {
  rule: string;
  file?: string;
  line?: number;
  severity: string;
  cwe?: string;
}

/**
 * The identity a dedup pass keys on: the tool, its rule, and the location.
 *
 * Findings carry no such key today — `id` is per tool, sometimes a random UUID —
 * so a cross-tool dedup has to derive it. These tests assert the key is stable
 * and, where the tool gives one per finding, unique.
 */
const identity = (f: ScanFinding, ruleOf: (f: ScanFinding) => string): string =>
  [f.tool, ruleOf(f), f.location?.file ?? '-', f.location?.line ?? '-'].join('|');

describe('opengrep parser (captured)', () => {
  it('parses captured `opengrep scan --json` output into exactly these findings', async () => {
    const { parseOpenGrepOutput } = await import('../../src/scanners/opengrep.js');
    const findings = parseOpenGrepOutput(
      JSON.parse(captured('opengrep/opengrep.json')) as Parameters<typeof parseOpenGrepOutput>[0]
    );

    const rows: Row[] = findings.map((f) => ({
      rule: f.ruleId,
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
      cwe: f.cwe,
    }));

    expect(rows).toEqual([
      {
        rule: 'generic.secrets.security.detected-stripe-api-key.detected-stripe-api-key',
        file: 'tests/fixtures/scan/app/billing.env',
        line: 1,
        severity: 'high',
        cwe: 'CWE-798: Use of Hard-coded Credentials',
      },
      {
        rule: 'generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value',
        file: 'tests/fixtures/scan/app/billing.env',
        line: 2,
        severity: 'high',
        cwe: 'CWE-798: Use of Hard-coded Credentials',
      },
      {
        rule: 'generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value',
        file: 'tests/fixtures/scan/app/config.ts',
        line: 2,
        severity: 'high',
        cwe: 'CWE-798: Use of Hard-coded Credentials',
      },
      {
        rule: 'python.lang.security.audit.subprocess-shell-true.subprocess-shell-true',
        file: 'tests/fixtures/scan/app/vulnerable.py',
        line: 20,
        severity: 'high',
        cwe: "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
      },
      {
        rule: 'generic.secrets.security.detected-private-key.detected-private-key',
        file: 'tests/fixtures/scan/deploy/example_key.pem',
        line: 1,
        severity: 'high',
        cwe: 'CWE-798: Use of Hard-coded Credentials',
      },
    ]);

    // Every finding in this capture is severity ERROR, which opengrep does not
    // use elsewhere in its JSON; `high` is the mapping under test.
    expect(findings.every((f) => f.severity === 'high')).toBe(true);
    expect(
      new Set(findings.map((f) => identity(f, (x) => String((x as { ruleId?: string }).ruleId ?? '')))).size
    ).toBe(5);
  });
});

describe('bandit parser (captured)', () => {
  it('parses captured `bandit -f json` output into exactly these findings', async () => {
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const findings = new BanditScanner({}).parseOutput(captured('bandit/bandit.json'));

    const rows: Row[] = findings.map((f) => ({
      rule: String(f.metadata?.['testId']),
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
      cwe: f.cwe,
    }));

    expect(rows).toEqual([
      { rule: 'B403', file: 'tests/fixtures/scan/app/vulnerable.py', line: 2, severity: 'low', cwe: 'CWE-502' },
      { rule: 'B404', file: 'tests/fixtures/scan/app/vulnerable.py', line: 4, severity: 'low', cwe: 'CWE-78' },
      { rule: 'B301', file: 'tests/fixtures/scan/app/vulnerable.py', line: 8, severity: 'medium', cwe: 'CWE-502' },
      { rule: 'B307', file: 'tests/fixtures/scan/app/vulnerable.py', line: 12, severity: 'medium', cwe: 'CWE-78' },
      { rule: 'B605', file: 'tests/fixtures/scan/app/vulnerable.py', line: 16, severity: 'high', cwe: 'CWE-78' },
      { rule: 'B602', file: 'tests/fixtures/scan/app/vulnerable.py', line: 20, severity: 'high', cwe: 'CWE-78' },
      { rule: 'B608', file: 'tests/fixtures/scan/app/vulnerable.py', line: 25, severity: 'medium', cwe: 'CWE-89' },
    ]);

    expect(new Set(findings.map((f) => identity(f, (x) => String(x.metadata?.['testId'])))).size).toBe(7);
  });
});

describe('trivy parser (captured)', () => {
  const findingsOf = async (): Promise<ScanFinding[]> => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    return new TrivyScanner({}).parseOutput(captured('trivy/trivy.json'));
  };

  it('parses captured `trivy fs --format json` output into exactly these findings', async () => {
    const findings = await findingsOf();

    const rows: Row[] = findings.map((f) => ({
      rule: String(f.metadata?.['ruleId'] ?? f.id),
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
    }));

    expect(rows).toEqual([
      { rule: 'DS-0001', file: 'Dockerfile', line: 1, severity: 'medium' },
      { rule: 'DS-0002', file: 'Dockerfile', line: 5, severity: 'high' },
      // Trivy reports no line for a file-level failure, and none is invented.
      { rule: 'DS-0026', file: 'Dockerfile', line: undefined, severity: 'low' },
      { rule: 'AWS-0086', file: 'deploy/main.tf', line: 1, severity: 'high' },
      { rule: 'AWS-0087', file: 'deploy/main.tf', line: 1, severity: 'high' },
      { rule: 'AWS-0089', file: 'deploy/main.tf', line: 1, severity: 'low' },
      { rule: 'AWS-0090', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'AWS-0091', file: 'deploy/main.tf', line: 1, severity: 'high' },
      { rule: 'AWS-0092', file: 'deploy/main.tf', line: 3, severity: 'high' },
      { rule: 'AWS-0093', file: 'deploy/main.tf', line: 1, severity: 'high' },
      { rule: 'AWS-0094', file: 'deploy/main.tf', line: 1, severity: 'low' },
      { rule: 'AWS-0099', file: 'deploy/main.tf', line: 6, severity: 'low' },
      {
        rule: 'AWS-0107',
        file: 'deploy/main.tf',
        line: 12,
        severity: 'high',
      },
      { rule: 'AWS-0124', file: 'deploy/main.tf', line: 8, severity: 'low' },
      { rule: 'AWS-0132', file: 'deploy/main.tf', line: 1, severity: 'high' },
      { rule: 'aws-access-key-id', file: 'app/billing.env', line: 2, severity: 'critical' },
      { rule: 'aws-secret-access-key', file: 'app/billing.env', line: 3, severity: 'critical' },
      { rule: 'stripe-secret-token', file: 'app/billing.env', line: 1, severity: 'critical' },
    ]);

    expect(findings.length).toBe(18);
    // Trivy writes severity in upper case and uses LOW/MEDIUM/HIGH/CRITICAL;
    // the capture contains all four, so this asserts the mapping on real data.
    expect(new Set(findings.map((f) => f.severity))).toEqual(
      new Set(['medium', 'high', 'low', 'critical'])
    );
  });

  it('keys each misconfiguration on its Trivy rule id and location, not a random UUID', async () => {
    const findings = await findingsOf();
    const misconfigs = findings.filter((f) => /^(DS|AWS)-\d+$/.test(String(f.metadata?.['ruleId'])));

    // A misconfiguration's key is its Trivy rule id and the place it fired: the
    // rule alone would collapse two files that violate the same rule into one
    // finding. The secret findings carry Trivy's secret rule name instead, and
    // their `id` is a per-run UUID: only the rule name is stable.
    expect(misconfigs.length).toBe(15);
    expect(misconfigs.map((f) => f.id)).toEqual(
      misconfigs.map(
        (f) => `${String(f.metadata?.['ruleId'])}:${f.location?.file ?? 'unknown'}:${f.location?.line ?? 0}`
      )
    );
    expect(new Set(misconfigs.map((f) => f.id)).size).toBe(misconfigs.length);
    expect(
      new Set(findings.map((f) => identity(f, (x) => String(x.metadata?.['ruleId'])))).size
    ).toBe(findings.length);
  });
});

describe('trivy finding classes', () => {
  it('tags a package CVE with its class and keeps the CVE identity', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const report = {
      SchemaVersion: 2,
      Results: [
        {
          Target: 'package-lock.json',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2021-44228',
              PkgName: 'log4j-core',
              InstalledVersion: '2.14.0',
              FixedVersion: '2.15.0',
              Severity: 'CRITICAL',
              Title: 'Remote code execution in log4j-core',
            },
          ],
          Secrets: [
            { RuleID: 'aws-access-key-id', Category: 'AWS', Severity: 'CRITICAL', Match: 'AKIA...' },
          ],
          Misconfigurations: [
            { ID: 'DS002', Title: "user should not be 'root'", Severity: 'HIGH', Type: 'Dockerfile' },
          ],
        },
      ],
    };

    const findings = new TrivyScanner({}).parseOutput(JSON.stringify(report));
    const vulnerability = findings.find((finding) => finding.category === 'vulnerability');
    expect(vulnerability?.metadata).toMatchObject({ vulnerabilityId: 'CVE-2021-44228', pkgName: 'log4j-core' });
    expect(findings.find((finding) => finding.category === 'secret')).toBeDefined();
    expect(findings.find((finding) => finding.category === 'misconfiguration')).toBeDefined();
  });
});

describe('betterleaks parser (captured)', () => {
  it('parses captured `betterleaks detect --report-format json` output into exactly these findings', async () => {
    const { parseBetterLeaksReport } = await import('../../src/scanners/betterleaks.js');
    const findings = parseBetterLeaksReport(captured('betterleaks/betterleaks.json'));

    const rows: Row[] = findings.map((f) => ({
      rule: String(f.metadata?.['ruleId']),
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
    }));

    expect(rows).toEqual([
      { rule: 'stripe-access-token', file: 'tests/fixtures/scan/app/billing.env', line: 1, severity: 'high' },
      { rule: 'generic-api-key', file: 'tests/fixtures/scan/app/billing.env', line: 3, severity: 'low' },
      { rule: 'generic-api-key', file: 'tests/fixtures/scan/app/config.ts', line: 3, severity: 'low' },
      { rule: 'private-key', file: 'tests/fixtures/scan/deploy/example_key.pem', line: 1, severity: 'high' },
    ]);

    // The capture holds two private-key entries on one PEM line: the block
    // itself and the same block decoded from base64 (`Tags: decoded:base64`).
    // One secret found twice is one finding, so the decoded copy is dropped —
    // the raw capture still shows both, which is what the tool reported.
    const capturedEntries = JSON.parse(captured('betterleaks/betterleaks.json')) as unknown[];
    expect(capturedEntries.length).toBe(5);
    expect(new Set(findings.map((f) => identity(f, (x) => String(x.metadata?.['ruleId'])))).size).toBe(4);
  });

  it('keeps two different secrets on one line, and drops only a same-span decode', async () => {
    const { parseBetterLeaksReport } = await import('../../src/scanners/betterleaks.js');
    const entry = (extra: Record<string, unknown>) => ({
      RuleID: 'generic-api-key',
      File: 'minified/config.json',
      StartLine: 1,
      StartColumn: 10,
      EndLine: 1,
      EndColumn: 60,
      Secret: 'REDACTED',
      Match: 'REDACTED',
      Entropy: 5.1,
      Attributes: { confidence: 'low' },
      Fingerprint: 'minified/config.json:generic-api-key:1',
      Tags: [],
      ...extra,
    });
    const findings = parseBetterLeaksReport(
      JSON.stringify([
        entry({}),
        // A second credential on the same line, decoded from base64: same file,
        // rule and line, a different span. Keying the dedupe on the line treated
        // it as a duplicate and dropped it.
        entry({ StartColumn: 70, EndColumn: 120, Tags: ['decoded:base64', 'decode-depth:1'] }),
        // The first secret again, decoded from base64: the same span.
        entry({ Tags: ['decoded:base64', 'decode-depth:1'], Entropy: 4.2 }),
      ])
    );

    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.location?.column)).toEqual([10, 70]);
  });

  it('carries betterleaks\' own confidence into metadata, and grades severity by it', async () => {
    const { parseBetterLeaksReport } = await import('../../src/scanners/betterleaks.js');
    const findings = parseBetterLeaksReport(captured('betterleaks/betterleaks.json'));

    // Confidence is the reason for the switch from Betterleaks: a generic-rule hit
    // betterleaks is unsure about is not reported at the same severity as a
    // private key it is sure about.
    const byRule = (rule: string) =>
      findings.filter((f) => f.metadata?.['ruleId'] === rule).map((f) => [f.metadata?.['confidence'], f.severity]);

    expect(byRule('private-key')).toEqual([['high', 'high']]);
    expect(byRule('stripe-access-token')).toEqual([['high', 'high']]);
    expect(byRule('generic-api-key')).toEqual([
      ['low', 'low'],
      ['low', 'low'],
    ]);
  });

  it('shape-only: a validated finding carries its validation status and reason', async () => {
    // Not a capture: validation calls the credential's live provider, so the
    // capture used for the rest of these tests runs without `--validation`. This
    // is the field pair betterleaks 1.10.1 writes when it is enabled.
    const { parseBetterLeaksReport } = await import('../../src/scanners/betterleaks.js');
    const findings = parseBetterLeaksReport(
      JSON.stringify([
        {
          RuleID: 'stripe-access-token',
          Description: 'Found a Stripe Access Token',
          StartLine: 1,
          EndLine: 1,
          StartColumn: 19,
          EndColumn: 63,
          Match: 'REDACTED',
          Secret: 'REDACTED',
          File: 'app/billing.env',
          Attributes: { confidence: 'high', path: 'app/billing.env', resource: 'fs.content' },
          Tags: [],
          ValidationStatus: 'invalid',
          ValidationReason: 'Unauthorized',
          Fingerprint: 'app/billing.env:stripe-access-token:1',
        },
      ])
    );

    expect(findings[0]?.metadata).toMatchObject({
      confidence: 'high',
      validationStatus: 'invalid',
      validationReason: 'Unauthorized',
    });
  });

  it('never carries the unredacted credential into a finding', async () => {
    const { parseBetterLeaksReport } = await import('../../src/scanners/betterleaks.js');
    const findings = parseBetterLeaksReport(captured('betterleaks/betterleaks.json'));
    const serialised = JSON.stringify(findings);

    expect(serialised).not.toContain('Zx9Kq2LmP4Rt7Vw1Yb3Nc6Hd8Jf5Gs0Aa2Bd4Ce');
    expect(serialised).not.toContain('BEGIN RSA PRIVATE KEY');
  });
});

describe('bearer parser (captured)', () => {
  it('parses captured `bearer scan --format json` output into exactly these findings', async () => {
    const { parseBearerReport } = await import('../../src/scanners/bearer.js');
    // Parsed without a scan path: the rows below are bearer's own file names,
    // so the mapping under test is the severity, rule, line and CWE. The path
    // form each adapter reports is asserted separately, below.
    const findings = parseBearerReport(JSON.parse(captured('bearer/bearer.json')));

    const rows: Row[] = findings.map((f) => ({
      rule: String(f.metadata?.['ruleId']),
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
      cwe: f.cwe,
    }));

    expect(rows).toEqual([
      { rule: 'python_lang_avoid_pickle', file: 'app/vulnerable.py', line: 8, severity: 'critical', cwe: 'CWE-502' },
      {
        rule: 'python_lang_eval_using_user_input',
        file: 'app/vulnerable.py',
        line: 12,
        severity: 'critical',
        cwe: 'CWE-95',
      },
      {
        rule: 'python_lang_os_command_injection',
        file: 'app/vulnerable.py',
        line: 16,
        severity: 'critical',
        cwe: 'CWE-78',
      },
      {
        rule: 'python_lang_os_command_injection',
        file: 'app/vulnerable.py',
        line: 20,
        severity: 'critical',
        cwe: 'CWE-78',
      },
      { rule: 'python_lang_sql_injection', file: 'app/vulnerable.py', line: 25, severity: 'critical', cwe: 'CWE-89' },
    ]);

    // Each finding is a data-flow result, so it carries the rule's own
    // description with its remediation steps rather than a bare message.
    expect(findings[0]?.metadata?.['ruleDescription']).toContain('Remediations');
    expect(findings[0]?.evidence).toContain('pickle.loads');
  });

  it('reports a path carrying the target prefix, like the other code adapters', async () => {
    const { parseBearerReport } = await import('../../src/scanners/bearer.js');
    const report = JSON.parse(captured('bearer/bearer.json'));

    // A relative target keeps its prefix, which is exactly what opengrep emits
    // for the same scan. Bearer's own `filename` is relative to the scanned
    // root, so without this a policy rule matching
    // `tests/fixtures/scan/app/*` would miss the finding.
    expect(parseBearerReport(report, 'tests/fixtures/scan')[0]?.location?.file).toBe(
      'tests/fixtures/scan/app/vulnerable.py'
    );

    // An absolute target keeps absolute paths, for the same reason.
    const absoluteScan = parseBearerReport(report, '/tmp/demo-tree')[0];
    expect(absoluteScan?.location?.file).toBe('/tmp/demo-tree/app/vulnerable.py');
    expect(absoluteScan?.metadata?.['fullPath']).toBeTruthy();
  });
});

describe('trufflehog parser (captured)', () => {
  it('parses captured `trufflehog filesystem --json` output into exactly one finding', async () => {
    const { TruffleHogScanner } = await import('../../src/scanners/trufflehog.js');
    const findings = new TruffleHogScanner({}).parseOutput(captured('trufflehog/trufflehog.jsonl'));

    expect(findings.length).toBe(1);
    expect(findings[0]).toMatchObject({
      tool: 'trufflehog',
      severity: 'high',
      location: { file: 'tests/fixtures/scan/app/billing.env', line: 1 },
      metadata: { detectorName: 'Stripe' },
    });
    // The unverified credential itself must not survive normalisation.
    expect(findings[0]?.metadata?.['rawFinding']).toBeUndefined();
    expect(JSON.stringify(findings)).not.toContain('sk_live_' + '51H8QxR2eZvKYlo2C9aBcDeFgHiJkLmNoPqRs');
  });
});

describe('checkov parser (captured)', () => {
  it('parses captured `checkov --output json` output into exactly the failed checks', async () => {
    const { CheckovScanner } = await import('../../src/scanners/checkov.js');
    const findings = new CheckovScanner({}).parseOutput(captured('checkov/checkov.json'));

    const rows: Row[] = findings.map((f) => ({
      rule: String(f.metadata?.['ruleId']),
      file: f.location?.file,
      line: f.location?.line,
      severity: f.severity,
    }));

    expect(rows).toEqual([
      { rule: 'CKV_DOCKER_2', file: 'Dockerfile', line: 1, severity: 'medium' },
      { rule: 'CKV_DOCKER_7', file: 'Dockerfile', line: 1, severity: 'medium' },
      { rule: 'CKV_DOCKER_8', file: 'Dockerfile', line: 5, severity: 'medium' },
      { rule: 'CKV2_AWS_5', file: 'deploy/main.tf', line: 6, severity: 'medium' },
      { rule: 'CKV2_AWS_61', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV2_AWS_62', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV2_AWS_6', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_144', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_145', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_18', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_20', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_21', file: 'deploy/main.tf', line: 1, severity: 'medium' },
      { rule: 'CKV_AWS_23', file: 'deploy/main.tf', line: 6, severity: 'medium' },
      { rule: 'CKV_AWS_24', file: 'deploy/main.tf', line: 6, severity: 'medium' },
    ]);

    // This capture holds 43 checks, 29 of which passed. A passing check is not a
    // finding, so only the 14 failures come through.
    const raw = JSON.parse(captured('checkov/checkov.json')) as Array<{
      results: { failed_checks: unknown[]; passed_checks: unknown[] };
    }>;
    const totals = raw.reduce(
      (acc, report) => ({
        failed: acc.failed + report.results.failed_checks.length,
        passed: acc.passed + report.results.passed_checks.length,
      }),
      { failed: 0, passed: 0 }
    );
    expect(totals).toEqual({ failed: 14, passed: 29 });
    expect(findings.length).toBe(totals.failed);
    expect(new Set(findings.map((f) => identity(f, (x) => String(x.metadata?.['ruleId'])))).size).toBe(14);
  });
});

describe('grype parser (captured)', () => {
  it('parses captured `grype dir: --output json` output into exactly these findings', async () => {
    const { GrypeScanner } = await import('../../src/scanners/grype.js');
    const findings = new GrypeScanner({}).parseResult(captured('grype/grype.json'));

    const rows: Row[] = findings.map((f) => ({
      rule: f.id,
      file: f.location?.file,
      severity: f.severity,
    }));

    expect(rows).toEqual([
      { rule: 'GHSA-35jh-r3h4-6jhm', file: 'package-lock.json', severity: 'high' },
      { rule: 'GHSA-xvch-5gv4-984h', file: 'package-lock.json', severity: 'critical' },
      { rule: 'GHSA-p6mc-m468-83gw', file: 'package-lock.json', severity: 'high' },
      { rule: 'GHSA-29mw-wpgm-hmr9', file: 'package-lock.json', severity: 'medium' },
      { rule: 'GHSA-r5fr-rjxr-66jc', file: 'package-lock.json', severity: 'high' },
      { rule: 'GHSA-xxjr-mmjv-4gpg', file: 'package-lock.json', severity: 'medium' },
      { rule: 'GHSA-vh95-rmgr-6w4m', file: 'package-lock.json', severity: 'medium' },
    ]);

    // Grype reports Grype-style title case severities (Critical/High/Medium);
    // the capture holds all three, so this asserts the mapping on real output.
    expect(findings.map((f) => f.severity)).toEqual([
      'high',
      'critical',
      'high',
      'medium',
      'high',
      'medium',
      'medium',
    ]);
    expect(findings[0]?.metadata).toMatchObject({ packageName: 'lodash', packageVersion: '4.17.15' });
  });
});
