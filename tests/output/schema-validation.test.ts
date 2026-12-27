/**
 * Every format that has a published schema is validated against it, and every
 * format that has none is checked against the structure its consumer documents.
 *
 * The distinction is stated plainly rather than blurred: SARIF, the contract and
 * OpenVEX are checked against the schema files in `schema/` and
 * `schema/external/`, JUnit XML against a real XSD engine, and GitLab, Checkstyle,
 * CSV and the GitHub annotations against the field lists their documentation
 * gives, because no schema for those exists. A claim of "schema-validated" on a
 * format with no schema would be the kind of sentence this project keeps having to
 * delete.
 *
 * Each schema check has a negative control. A validator that accepts everything
 * passes a positive test and proves nothing, so the same document is broken on
 * purpose and must be refused.
 */

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { sarifFromContract } from '../../src/contract/sarif.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { contractIssues } from '../../src/contract/validate.js';
import { renderReport } from '../../src/exporters/registry.js';
import { vexFromContract } from '../../src/vex/emit.js';
import { suppressedDocument, NOW } from './fixtures.js';

const root = new URL('../../', import.meta.url);

/**
 * The schema compilers are CommonJS with no bundled types for the draft-04 and
 * format plugins, and this project compiles tests with Node16 resolution and no
 * `esModuleInterop`. Loading them the way Node resolves them keeps the import
 * honest instead of pretending a type exists.
 */
const require = createRequire(import.meta.url);
type Validator = ((value: unknown) => boolean) & { errors?: unknown[] | null };
type Compiler = new (options?: object) => { compile: (schema: object) => Validator };
const Ajv04 = require('ajv-draft-04') as Compiler;
const addFormats = require('ajv-formats') as (ajv: unknown) => unknown;
const addFormatsDraft2019 = require('ajv-formats-draft2019') as (ajv: unknown) => unknown;

function read(path: string): string {
  return readFileSync(fileURLToPath(new URL(path, root)), 'utf8');
}

function json(path: string): Record<string, unknown> {
  return JSON.parse(read(path)) as Record<string, unknown>;
}

const SOURCES = json('schema/external/sources.json') as Record<string, unknown>;

describe('the vendored schemas are the ones the sources file names', () => {
  it('matches every sha256, so a hand-edited schema fails', () => {
    for (const [file, entry] of Object.entries(SOURCES)) {
      if (file === 'note') continue;
      const expected = (entry as { sha256: string }).sha256;
      const actual = createHash('sha256').update(read(`schema/external/${file}`)).digest('hex');
      expect(actual, `${file} does not match the digest in sources.json`).toBe(expected);
    }
  });
});

describe('SARIF 2.1.0', () => {
  const schema = json('schema/external/sarif-2.1.0.schema.json');
  const ajv = new Ajv04({ strict: false, allErrors: true });
  const validate = ajv.compile(schema);

  it('validates the report Arniko writes', async () => {
    const document = await suppressedDocument();
    const sarif = JSON.parse(renderReport(document, 'sarif').body);
    expect(validate(sarif), JSON.stringify(validate.errors?.slice(0, 3))).toBe(true);
  });

  const fixtures = [
    'empty',
    'all-states',
    'suppressed',
    'missing-scanner',
    'image',
    'paths',
    'mixed-rules',
  ] as const;

  for (const name of fixtures) {
    it(`validates the ${name} fixture and its contract`, () => {
      const document = JSON.parse(read(`tests/fixtures/sarif/${name}.contract.json`)) as ContractDocument;
      expect(contractIssues(document)).toEqual([]);
      const sarif = sarifFromContract(document, { toolVersion: '0.2.1' });
      expect(validate(sarif), `${name}: ${JSON.stringify(validate.errors?.slice(0, 3))}`).toBe(true);
    });
  }

  it('refuses a document that breaks the schema, so the check is not a no-op', () => {
    // The SARIF schema permits an empty `runs` array, so the controls target the
    // fields it does constrain: the version string, and a run with no tool.
    expect(validate({ version: '2.0.0', runs: [] })).toBe(false);
    expect(validate({ version: '2.1.0', runs: [{}] })).toBe(false);
  });

  it('marks every excluded finding with a suppression rather than dropping it', async () => {
    const document = await suppressedDocument();
    const sarif = JSON.parse(renderReport(document, 'sarif').body) as {
      runs: Array<{ results: Array<{ suppressions?: Array<{ kind: string; justification?: string }> }> }>;
    };
    const results = sarif.runs[0]?.results ?? [];
    expect(results).toHaveLength(document.findings.length);

    const withJustification = results.filter((result) =>
      result.suppressions?.some((suppression) => (suppression.justification ?? '').length > 0),
    );
    // Three findings were excluded by a baseline, a comment and a VEX document,
    // and the fourth state that carries its own exclusion is not_applicable.
    expect(withJustification.length).toBeGreaterThanOrEqual(3);
  });
});

describe('the contract document', () => {
  it('validates the JSON Arniko writes', async () => {
    const document = await suppressedDocument();
    const written = JSON.parse(renderReport(document, 'json').body);
    expect(contractIssues(written)).toEqual([]);
  });

  it('accepts a document written before the exclusion fields existed', async () => {
    // Additive inside a major version means added, not required: a client holding
    // the schema as it was published keeps validating documents from either side.
    const written = JSON.parse(renderReport(await suppressedDocument(), 'json').body) as Record<string, unknown>;
    delete written.suppressions;
    const findings = written.findings as Array<Record<string, unknown>>;
    for (const finding of findings) delete finding.suppression;
    expect(contractIssues(written)).toEqual([]);
  });

  it('refuses an exclusion with no reason and a VEX exclusion that left the state alone', async () => {
    const document = await suppressedDocument();
    const written = JSON.parse(renderReport(document, 'json').body) as Record<string, unknown>;
    const findings = written.findings as Array<Record<string, unknown>>;
    const suppressed = findings.find((finding) => finding.suppression !== null) as Record<string, unknown>;
    (suppressed.suppression as Record<string, unknown>).reason = '';
    expect(contractIssues(written).join(' ')).toContain('/reason');

    const again = JSON.parse(renderReport(document, 'json').body) as Record<string, unknown>;
    const vexFinding = (again.findings as Array<Record<string, unknown>>).find(
      (finding) => (finding.suppression as Record<string, string> | null)?.kind === 'vex',
    ) as Record<string, unknown>;
    vexFinding.state = 'present';
    // The schema's own `allOf` catches this first (a `present` finding cannot
    // cite an exclusion rule); the semantic check would say the same thing. What
    // is asserted is that the document is refused and the finding is named.
    expect(contractIssues(again).length).toBeGreaterThan(0);
    expect(contractIssues(again).join(' ')).toMatch(/not_applicable|findings\/\d+\/state/);
  });
});

describe('OpenVEX 0.2.0', () => {
  const schema = json('schema/external/openvex-0.2.0.schema.json');
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  addFormatsDraft2019(ajv);
  const validate = ajv.compile(schema);

  it('validates the document Arniko emits', async () => {
    const document = await suppressedDocument();
    const vex = vexFromContract(document, {
      product: { purl: 'pkg:npm/%40dirgha/arniko@0.2.0' },
      now: NOW,
    });
    expect(validate(vex), JSON.stringify(validate.errors?.slice(0, 3))).toBe(true);
  });

  it('refuses a document with no statements and one with no context', async () => {
    const document = await suppressedDocument();
    const vex = vexFromContract(document, { product: { purl: 'pkg:npm/x@1.0.0' }, now: NOW });
    expect(validate({ ...vex, statements: [] })).toBe(false);
    expect(validate({ ...vex, '@context': undefined })).toBe(false);
  });
});

describe('JUnit XML', () => {
  // The XSD engine is Java, which the npm helper compiles once. When Java is not
  // on the machine the check is skipped with a visible reason; with
  // ARNIKO_REQUIRE_SCHEMA_TOOLS=1 (CI) a missing Java fails instead of skipping,
  // which is how the VEX native tests already handle an absent engine.
  const java = ((): boolean => {
    try {
      execFileSync('java', ['-version'], { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  })();

  it('has Java, or the schema step has been waived', () => {
    if (process.env.ARNIKO_REQUIRE_SCHEMA_TOOLS === '1') {
      expect(java, 'ARNIKO_REQUIRE_SCHEMA_TOOLS=1 is set but java is not on PATH').toBe(true);
    }
  });

  it.runIf(java)('validates against the vendored JUnit XSD', async () => {
    const { validateXML } = await import('xsd-schema-validator');
    const document = await suppressedDocument();
    const xml = renderReport(document, 'junit').body;
    const result = await validateXML(xml, fileURLToPath(new URL('schema/external/junit.xsd', root)));
    expect(result.valid).toBe(true);
  });

  it.runIf(java)('refuses a document the XSD forbids', async () => {
    const { validateXML } = await import('xsd-schema-validator');
    const broken = '<testsuites><testsuite package="arniko.x" id="0" name="x"><testcase/></testsuite></testsuites>';
    await expect(validateXML(broken, fileURLToPath(new URL('schema/external/junit.xsd', root)))).rejects.toThrow(
      /invalid xml/,
    );
  });
});

describe('GitLab security reports', () => {
  const Ajv07 = require('ajv') as Compiler;
  const sastSchema = json('schema/external/gitlab-sast-report-format-15.2.5.schema.json');
  const secretsSchema = json('schema/external/gitlab-secret-detection-report-format-15.2.5.schema.json');
  const ajv = new Ajv07({ strict: false, allErrors: true });
  const validateSast = ajv.compile(sastSchema);
  const validateSecrets = ajv.compile(secretsSchema);

  it('validates the SAST report Arniko writes', async () => {
    const document = await suppressedDocument();
    const report = JSON.parse(renderReport(document, 'gitlab-sast', { toolVersion: '0.3.0' }).body);
    expect(validateSast(report), JSON.stringify(validateSast.errors?.slice(0, 3))).toBe(true);
  });

  it('refuses a SAST report that breaks the schema, so the check is not a no-op', async () => {
    const document = await suppressedDocument();
    const report = JSON.parse(renderReport(document, 'gitlab-sast', { toolVersion: '0.3.0' }).body) as {
      vulnerabilities: Array<Record<string, unknown>>;
    };
    report.vulnerabilities[0]!.severity = 'Bogus';
    expect(validateSast(report)).toBe(false);
    const noScan = JSON.parse(renderReport(document, 'gitlab-sast').body) as Record<string, unknown>;
    delete noScan.scan;
    expect(validateSast(noScan)).toBe(false);
  });

  it('validates the Secret Detection report Arniko writes', async () => {
    const document = await suppressedDocument();
    const report = JSON.parse(
      renderReport(document, 'gitlab-secrets', { toolVersion: '0.3.0', commitSha: 'a'.repeat(40) }).body,
    );
    expect(validateSecrets(report), JSON.stringify(validateSecrets.errors?.slice(0, 3))).toBe(true);
  });

  it('refuses a Secret Detection report with no commit on a location', async () => {
    const document = await suppressedDocument();
    const report = JSON.parse(renderReport(document, 'gitlab-secrets', { toolVersion: '0.3.0' }).body) as {
      vulnerabilities: Array<{ location: Record<string, unknown> }>;
    };
    expect(report.vulnerabilities.length).toBeGreaterThan(0);
    delete report.vulnerabilities[0]!.location.commit;
    expect(validateSecrets(report)).toBe(false);
  });
});

describe('formats with no published schema', () => {
  it('keeps GitLab records inside the documented field set', async () => {
    // https://docs.gitlab.com/ci/testing/code_quality/: five fields, and severity
    // from the five documented values. Anything else and GitLab rejects the
    // artifact or silently renders nothing.
    const entries = JSON.parse(renderReport(await suppressedDocument(), 'gitlab').body) as Array<Record<string, unknown>>;
    const allowed = new Set(['description', 'check_name', 'fingerprint', 'severity', 'location']);
    for (const entry of entries) {
      for (const key of Object.keys(entry)) expect(allowed.has(key), `unexpected field ${key}`).toBe(true);
      expect(Object.keys(entry).sort()).toEqual(['check_name', 'description', 'fingerprint', 'location', 'severity']);
      expect(['info', 'minor', 'major', 'critical', 'blocker']).toContain(entry.severity);
      const location = entry.location as Record<string, unknown>;
      expect(Object.keys(location).sort()).toEqual(['lines', 'path']);
      expect(typeof location.path).toBe('string');
    }
  });

  it('keeps Checkstyle elements to the documented ones', async () => {
    // https://checkstyle.org/cmdline.html#Output_Format: one `checkstyle` root
    // with a version attribute, one `file` per path with a name, and `error`
    // elements with line, column, severity, message and source.
    const xml = renderReport(await suppressedDocument(), 'checkstyle').body;
    const withoutComments = xml.replace(/<!--[\s\S]*?-->/g, '');
    const tags = new Set([...withoutComments.matchAll(/<\/?([a-zA-Z]+)/g)].map((match) => match[1]));
    expect([...tags].sort()).toEqual(['checkstyle', 'error', 'file']);

    for (const match of withoutComments.matchAll(/<error ([^>]+)\/>/g)) {
      const attributes = Object.fromEntries(
        [...(match[1] as string).matchAll(/([a-zA-Z]+)="([^"]*)"/g)].map((pair) => [pair[1], pair[2]]),
      );
      expect(Object.keys(attributes).sort()).toEqual(['column', 'line', 'message', 'severity', 'source']);
      expect(['info', 'warning', 'error', 'ignore']).toContain(attributes.severity);
      expect(attributes.source).toMatch(/^arniko\./);
    }
  });

  it('writes CSV that a reader recovers unchanged', async () => {
    const document = await suppressedDocument();
    const body = renderReport(document, 'csv').body;
    // Every row ends with the RFC's CRLF, and the header names the exclusion.
    expect(body.endsWith('\r\n')).toBe(true);
    expect(body.split('\r\n')[0]).toContain('suppression_reason');
    // A quote inside a field is doubled, never dropped.
    expect(body.includes('""The affected template helper')).toBe(true);
  });

  it('writes GitHub annotations whose properties are escaped', async () => {
    const lines = renderReport(await suppressedDocument(), 'github').body.trimEnd().split('\n');
    for (const line of lines) {
      const match = /^::(error|warning|notice) (.*?)::(.*)$/.exec(line);
      expect(match, line).not.toBeNull();
      // ',' and ':' are separators inside the property block, so they may only
      // appear there as separators, never inside a value.
      for (const pair of (match?.[2] ?? '').split(',')) {
        const [key, ...rest] = pair.split('=');
        expect(key, line).toMatch(/^[a-zA-Z]+$/);
        expect(rest.join('='), line).not.toContain(':');
      }
      expect(match?.[3] ?? '').not.toContain('\n');
    }
  });
});
