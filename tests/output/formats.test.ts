/**
 * Every output format, held to a golden file and to the invariants that make it
 * usable.
 *
 * The golden file catches a change nobody meant to make. The invariants catch the
 * things a golden file cannot: a GitLab report GitLab will not parse, a JUnit
 * suite whose counts do not match its cases, an annotation line whose escaping
 * truncates the message. A format that loses its excluded findings fails both.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { FORMATS, FORMAT_NAMES, renderReport, resolveFormat, type OutputFormat } from '../../src/exporters/registry.js';
import { CSV_COLUMNS } from '../../src/exporters/csv.js';
import { findViolations, opaqueValues, STATE_WORDS } from '../../src/contract/present.js';
import { csvRows } from './helpers.js';
import { rawDocument, suppressedDocument } from './fixtures.js';

const GOLDEN = fileURLToPath(new URL('../fixtures/output/golden/', import.meta.url));
const UPDATE = process.env.UPDATE_GOLDEN === '1';

/** The committed output for a format, written when UPDATE_GOLDEN=1. */
function golden(name: string, body: string): string {
  const path = `${GOLDEN}${name}`;
  if (UPDATE) {
    mkdirSync(GOLDEN, { recursive: true });
    writeFileSync(path, body);
    return body;
  }
  if (!existsSync(path)) {
    throw new Error(
      `no golden file at tests/fixtures/output/golden/${name}. Run UPDATE_GOLDEN=1 pnpm exec vitest run tests/output to write it, then read the diff before committing.`,
    );
  }
  return readFileSync(path, 'utf8');
}

/** The file each format's golden output lives in. */
const GOLDEN_FILES: Record<OutputFormat, string> = {
  json: 'suppressed.contract.json',
  sarif: 'suppressed.sarif.json',
  junit: 'suppressed.junit.xml',
  gitlab: 'suppressed.gitlab.json',
  github: 'suppressed.github.txt',
  checkstyle: 'suppressed.checkstyle.xml',
  csv: 'suppressed.csv',
  text: 'suppressed.text.txt',
  table: 'suppressed.table.txt',
  'findings-json': 'suppressed.findings-json.json',
  emacs: 'suppressed.emacs.txt',
  vim: 'suppressed.vim.txt',
  'gitlab-sast': 'suppressed.gitlab-sast.json',
};

describe('every format renders the document it was given', () => {
  it('resolves a name and its aliases, and refuses anything else', () => {
    expect(resolveFormat('sarif')).toBe('sarif');
    expect(resolveFormat('JUNIT')).toBe('junit');
    expect(resolveFormat('gitlab-code-quality')).toBe('gitlab');
    expect(resolveFormat('gh-annotations')).toBe('github');
    expect(resolveFormat('human')).toBe('text');
    expect(resolveFormat('json-fields')).toBe('findings-json');
    expect(resolveFormat('gitlab-sast-report')).toBe('gitlab-sast');
    expect(resolveFormat('rdjson')).toBeNull();
    expect(resolveFormat('')).toBeNull();
  });

  it('matches the golden file for every format', async () => {
    const document = await suppressedDocument();
    for (const format of FORMAT_NAMES) {
      const report = renderReport(document, format, { toolVersion: '0.2.0' });
      expect(report.body, `${format} is missing a trailing newline`).toMatch(/\n$/);
      expect(golden(GOLDEN_FILES[format], report.body), `${format} changed`).toBe(report.body);
    }
  });

  it('carries every finding state into the artifact, in all nine formats', async () => {
    // The state is the product's claim about a finding. A format that renders a
    // severity and a file but not the state tells a reader how bad something
    // looks, which is the one claim this product refuses to make on its own.
    const document = await suppressedDocument();
    const states = new Set(document.findings.map((finding) => finding.state));
    expect(states.size).toBeGreaterThan(2);
    // A tool reads the machine formats, so they carry the vocabulary token a
    // consumer filters on. A person reads the other two, so they carry the words.
    const machine = FORMAT_NAMES.filter((format) => format !== 'table' && format !== 'text');
    for (const format of machine) {
      const body = renderReport(document, format).body;
      for (const state of states) {
        expect(body, `${format} does not carry the state ${state}`).toContain(state);
      }
    }
    for (const format of ['table', 'text'] as const) {
      const body = renderReport(document, format).body;
      for (const state of states) {
        expect(body, `${format} does not carry the state ${state}`).toContain(STATE_WORDS[state]);
      }
    }
  });

  it('is deterministic: two renders of one document are byte-identical', async () => {
    const document = await suppressedDocument();
    for (const format of FORMAT_NAMES) {
      const first = renderReport(document, format).body;
      const second = renderReport(document, format).body;
      expect(second, format).toBe(first);
    }
  });

  it('carries every finding in the machine formats, excluded or not', async () => {
    const document = await suppressedDocument();
    const expected = document.findings.length;
    expect(expected).toBe(6);

    const sarif = JSON.parse(renderReport(document, 'sarif').body) as { runs: Array<{ results: unknown[] }> };
    expect(sarif.runs[0]?.results).toHaveLength(expected);

    expect(JSON.parse(renderReport(document, 'gitlab').body)).toHaveLength(expected);

    const rows = csvRows(renderReport(document, 'csv').body);
    expect(rows.header).toEqual([...CSV_COLUMNS]);
    // One row per finding, plus the coverage trailer: this run had two scanners
    // that did not complete, and a spreadsheet cannot say so anywhere else.
    expect(rows.records).toHaveLength(expected + 1);
    for (const record of rows.records) expect(record).toHaveLength(CSV_COLUMNS.length);
    const trailer = rows.records.at(-1) as string[];
    expect(trailer[0]).toBe('coverage');
    expect(trailer[rows.header.indexOf('message')]).toContain('did not run to completion');

    const checkstyle = renderReport(document, 'checkstyle').body;
    expect(checkstyle.match(/<error /g)).toHaveLength(expected);
    expect(checkstyle).toContain(`<!-- findings: ${expected}; excluded: 3 -->`);
  });
});

describe('GitLab Code Quality', () => {
  it('writes the four fields GitLab requires, with a stable fingerprint and a legal path', async () => {
    const document = await suppressedDocument();
    const entries = JSON.parse(renderReport(document, 'gitlab').body) as Array<{
      description: string;
      check_name: string;
      fingerprint: string;
      severity: string;
      location: { path: string; lines: { begin: number } };
    }>;

    const severities = new Set(['info', 'minor', 'major', 'critical', 'blocker']);
    for (const entry of entries) {
      expect(entry.description.length).toBeGreaterThan(0);
      expect(entry.check_name.length).toBeGreaterThan(0);
      // GitLab's docs: a unique fingerprint, a hash of the violation's contents.
      expect(entry.fingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(severities.has(entry.severity)).toBe(true);
      expect(entry.location.path.startsWith('./')).toBe(false);
      expect(entry.location.path.startsWith('/')).toBe(false);
      expect(entry.location.lines.begin).toBeGreaterThan(0);
    }
    expect(new Set(entries.map((entry) => entry.fingerprint)).size).toBe(entries.length);

    // The fingerprint survives a re-render, which is what stops GitLab opening the
    // same issue again on the next pipeline.
    const again = JSON.parse(renderReport(await suppressedDocument(), 'gitlab').body) as typeof entries;
    expect(again.map((entry) => entry.fingerprint)).toEqual(entries.map((entry) => entry.fingerprint));
  });
});

describe('GitHub annotations', () => {
  it('writes one well-formed workflow command per finding plus a coverage notice', async () => {
    const document = await suppressedDocument();
    const lines = renderReport(document, 'github').body.trimEnd().split('\n');
    expect(lines).toHaveLength(document.findings.length + 1);

    for (const line of lines) {
      expect(line).toMatch(/^::(error|warning|notice) .+::.+$/);
      expect(line).not.toMatch(/[\r\n]/);
      // Every property value has its separators escaped: an unescaped comma in a
      // title truncates the command and GitHub silently drops the rest.
      const properties = /^::(?:error|warning|notice) (.*?)::/.exec(line)?.[1] ?? '';
      for (const pair of properties.split(',')) {
        expect(pair).toMatch(/^[a-zA-Z]+=/);
      }
    }

    const excluded = lines.filter((line) => line.includes('Suppressed by'));
    expect(excluded).toHaveLength(3);
    for (const line of excluded) expect(line.startsWith('::notice ')).toBe(true);
    expect(lines.at(-1)).toMatch(/^::notice title=arniko::Coverage:/);
  });

  it('escapes the characters that would break the command line', async () => {
    const document = await suppressedDocument();
    const escaped = document.findings.find((finding) => finding.cwe === 'CWE-89');
    expect(escaped).toBeDefined();
    const line = renderReport(document, 'github').body
      .split('\n')
      .find((entry) => entry.includes('src/db.ts'));
    expect(line).toBeDefined();
    // The title property carries a colon, which must be percent-encoded rather
    // than ending the properties block early.
    expect(line).toContain('%3A');
  });
});

describe('Checkstyle XML', () => {
  it('groups rows by file and marks an excluded finding as info', async () => {
    const document = await suppressedDocument();
    const xml = renderReport(document, 'checkstyle').body;
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(xml).toMatch(/<checkstyle version="[^"]+">/);

    for (const file of ['src/db.ts', 'app/billing.env', 'pnpm-lock.yaml']) {
      expect(xml).toContain(`<file name="${file}">`);
    }
    // The excluded rows keep their place in the file with severity info, so a
    // reader sees them and a gate does not count them.
    expect(xml).toMatch(/severity="info" message="Path traversal: A request parameter reaches readFile \(reachable/);
    expect((xml.match(/source="arniko\.suppressed"/g) ?? []).length).toBe(3);
    expect((xml.match(/severity="error"/g) ?? []).length).toBe(2);
  });
});

describe('CSV', () => {
  it('quotes the fields that need it and keeps the exclusion columns filled', async () => {
    const document = await suppressedDocument();
    const { header, records } = csvRows(renderReport(document, 'csv').body);
    const suppressedAt = header.indexOf('suppressed');
    const reasonAt = header.indexOf('suppression_reason');

    expect(records.filter((record) => record[suppressedAt] === 'true')).toHaveLength(3);
    for (const record of records) {
      if (record[suppressedAt] === 'true') expect((record[reasonAt] ?? '').length).toBeGreaterThan(0);
    }
    // The VEX reason carries a quote and a semicolon, so it is only readable if
    // the field was quoted and the quote doubled.
    expect(renderReport(document, 'csv').body).toContain('""The affected template helper');
  });
});

describe('JUnit XML', () => {
  it('reports a broken scanner as an error and an excluded finding as skipped', async () => {
    const document = await suppressedDocument();
    const xml = renderReport(document, 'junit').body;

    // bandit failed: an errored case naming the failure kind, never an absent one.
    expect(xml).toContain('<error type="exit_nonzero" message="bandit exited with status 2">');
    // semgrep was not installed: skipped, with its reason.
    expect(xml).toContain('<skipped message="semgrep: not found on PATH">');
    expect((xml.match(/<skipped message="excluded by/g) ?? []).length).toBe(3);

    for (const match of xml.matchAll(/<testsuite ([^>]+)>/g)) {
      const attributes = match[1] as string;
      const count = (name: string): number => Number(new RegExp(`${name}="(\\d+)"`).exec(attributes)?.[1] ?? -1);
      const suiteStart = (match.index ?? 0) + match[0].length;
      const suiteEnd = xml.indexOf('</testsuite>', suiteStart);
      const body = xml.slice(suiteStart, suiteEnd);
      const cases = (body.match(/<testcase /g) ?? []).length;
      const failures = (body.match(/<failure /g) ?? []).length;
      const errors = (body.match(/<error /g) ?? []).length;
      const skipped = (body.match(/<skipped /g) ?? []).length;
      expect(count('tests'), 'tests does not count the cases').toBe(cases);
      expect(count('failures'), 'failures does not count the failing cases').toBe(failures);
      expect(count('errors'), 'errors does not count the errored cases').toBe(errors);
      expect(count('skipped'), 'skipped does not count the skipped cases').toBe(skipped);
    }
  });

  it('reports a finding whose scanner has no status entry, rather than dropping it', async () => {
    const raw = await rawDocument();
    const orphaned = {
      ...raw,
      scanners: raw.scanners.filter((scanner) => scanner.id !== 'opengrep'),
    };
    const xml = renderReport(orphaned, 'junit').body;
    // Four opengrep findings, none of them in a scanner entry, all still cased.
    expect(xml).toContain('<testsuite package="arniko.opengrep"');
    expect(xml).toContain('name="SQL injection"');
    // Four opengrep findings plus the two cases for the scanners that did not run.
    expect(xml.match(/<testcase /g)?.length).toBe(raw.findings.length + 2);
  });

  it('gives a scanner that ran and found nothing a passing case', async () => {
    const raw = await rawDocument();
    const quiet = {
      ...raw,
      scanners: [{ id: 'opengrep', version: null, status: 'completed' as const, skipReason: null, failureKind: null, reason: null, durationMs: 12, findings: 0 }],
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      states: { exploitable: 0, reachable: 0, present: 0, unreachable: 0, not_applicable: 0, unknown: 0 },
      coverage: { ...raw.coverage, requested: 1, completed: 1, skipped: 0, failed: 0, skippedScanners: [], failedScanners: [] },
    };
    const xml = renderReport(quiet, 'junit').body;
    expect(xml).toContain('name="opengrep completed with no findings"');
    expect(xml).not.toContain('<failure');
    expect(xml).not.toContain('<error');
  });
});

describe('the plain-text report', () => {
  it('reads per the presentation contract and names what was excluded', async () => {
    const document = await suppressedDocument();
    const text = renderReport(document, 'text').body;

    expect(findViolations(text, { opaque: opaqueValues(document) })).toEqual([]);
    expect(text).toContain('Findings (3)');
    expect(text).toContain('Excluded (3)');
    expect(text).toContain('Exclusions not applied (2)');
    expect(text).toMatch(/expired on 2026-06-01/);
    expect(text).toContain('accepted.json#2');
  });

  it('says a scan that checked nothing checked nothing', async () => {
    const raw = await rawDocument();
    const nothing = {
      ...raw,
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      states: { exploitable: 0, reachable: 0, present: 0, unreachable: 0, not_applicable: 0, unknown: 0 },
      coverage: {
        ...raw.coverage,
        requested: 1,
        completed: 0,
        skipped: 1,
        failed: 0,
        skippedScanners: ['opengrep'],
        failedScanners: [],
      },
      scanners: [
        {
          id: 'opengrep',
          version: null,
          status: 'skipped' as const,
          skipReason: 'binary_missing' as const,
          failureKind: null,
          reason: 'opengrep: not found on PATH',
          durationMs: null,
          findings: 0,
        },
      ],
    };
    const text = renderReport(nothing, 'text').body;
    expect(text).toContain('No findings in the analysed subset: 0 of 1 scanners completed.');
    expect(text).toContain('opengrep (skipped, binary missing)');
    expect(text).toContain('Findings: not reported — no scanner completed a scan.');
    expect(text).not.toContain('Findings: none outside the exclusions below.');
  });

  it('renders a target path that contains a word the presentation contract reserves', async () => {
    const raw = await rawDocument();
    const document = { ...raw, scan: { ...raw.scan, target: { ...raw.scan.target, value: '/srv/clean/app' } } };
    const text = renderReport(document, 'text').body;
    expect(text).toContain('scan of /srv/clean/app');
  });
});

describe('Emacs and Vim editor lines', () => {
  it('writes one location-first line per finding, with severity and state', async () => {
    const document = await suppressedDocument();
    const emacs = renderReport(document, 'emacs').body.trimEnd().split('\n');
    const vim = renderReport(document, 'vim').body.trimEnd().split('\n');
    expect(emacs).toHaveLength(document.findings.length);
    expect(vim).toHaveLength(document.findings.length);
    for (const [index, finding] of document.findings.entries()) {
      const where = `${finding.location?.file ?? document.scan.target.value}:${finding.location?.line ?? 0}:${finding.location?.column ?? 0}`;
      expect(emacs[index]?.startsWith(`${where}: ${finding.severity} ${finding.state}`), emacs[index]).toBe(true);
      expect(vim[index]?.startsWith(`${where}: ${finding.message}`), vim[index]).toBe(true);
      expect(vim[index]).toContain(`(${finding.severity}, ${finding.state}`);
    }
    expect(emacs[0]).not.toBe(vim[0]);
  });

  it('keeps one line per finding when a message contains a newline, and names the target for no-location findings', async () => {
    const raw = await rawDocument();
    const document = {
      ...raw,
      findings: [{ ...raw.findings[0]!, message: 'first line\nsecond line', location: null }],
    };
    for (const format of ['emacs', 'vim'] as const) {
      const lines = renderReport(document, format).body.trimEnd().split('\n');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain('first line second line');
      expect(lines[0]).toContain(`${document.scan.target.value}:0:0:`);
    }
  });

  it('writes nothing for a run with no findings', async () => {
    const raw = await rawDocument();
    const empty = { ...raw, findings: [] };
    expect(renderReport(empty, 'emacs').body).toBe('');
    expect(renderReport(empty, 'vim').body).toBe('');
  });
});

describe('GitLab SAST report', () => {
  it('writes the documented report shape with stable UUID ids and a scan block', async () => {
    const document = await suppressedDocument();
    const report = JSON.parse(renderReport(document, 'gitlab-sast', { toolVersion: '0.3.1' }).body) as {
      version: string;
      vulnerabilities: Array<{
        id: string;
        category: string;
        severity: string;
        description: string;
        location: { file: string; start_line: number; end_line: number };
        identifiers: Array<{ type: string; value: string }>;
      }>;
      scan: { type: string; status: string; analyzer: { id: string; version: string }; start_time: string; end_time: string };
    };
    expect(report.version).toBe('15.0.0');
    expect(report.vulnerabilities).toHaveLength(document.findings.length);
    expect(report.scan.type).toBe('sast');
    expect(report.scan.analyzer).toMatchObject({ id: 'arniko', version: '0.3.1' });
    // The fixture has a skipped and a failed scanner, so the run is not a success.
    expect(report.scan.status).toBe('failure');
    expect(report.scan.start_time).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    expect(report.scan.end_time).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    for (const vulnerability of report.vulnerabilities) {
      expect(vulnerability.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
      expect(vulnerability.category).toBe('sast');
      expect(vulnerability.location.file.startsWith('./')).toBe(false);
      expect(vulnerability.location.start_line).toBeGreaterThanOrEqual(1);
      expect(vulnerability.identifiers.length).toBeGreaterThan(0);
    }
    const suppressed = report.vulnerabilities.filter((vulnerability) => vulnerability.description.includes('suppressed by'));
    expect(suppressed.length).toBeGreaterThan(0);
    for (const vulnerability of suppressed) expect(vulnerability.severity).toBe('Info');
    const again = JSON.parse(renderReport(document, 'gitlab-sast', { toolVersion: '0.3.1' }).body);
    expect(again).toEqual(report);
  });

  it('reports a completed run as success and a scan-wide finding against the target', async () => {
    const raw = await rawDocument();
    const document = {
      ...raw,
      scanners: raw.scanners.map((entry) => ({ ...entry, status: 'completed' as const })),
      findings: [{ ...raw.findings[0]!, location: null }],
    };
    const report = JSON.parse(renderReport(document, 'gitlab-sast').body) as {
      scan: { status: string };
      vulnerabilities: Array<{ location: { file: string }; description: string }>;
    };
    expect(report.scan.status).toBe('success');
    expect(report.vulnerabilities[0]?.location.file).toBeTruthy();
    expect(report.vulnerabilities[0]?.description).toContain('scan-wide');
  });
});

describe('the findings JSON projection', () => {
  it('carries the documented field set, UTF-16 columns and scanner errors', async () => {
    const document = await suppressedDocument();
    const projected = JSON.parse(renderReport(document, 'findings-json').body) as {
      schema: string;
      engine_kind: string;
      results: Array<Record<string, unknown>>;
      errors: Array<{ scanner: string; status: string; reason: string | null }>;
    };
    expect(projected.schema).toBe('arniko.findings-json/1');
    expect(projected.engine_kind).toBe('native');
    expect(projected.results).toHaveLength(document.findings.length);
    for (const [index, finding] of document.findings.entries()) {
      const result = projected.results[index] as Record<string, any>;
      for (const field of [
        'check_id',
        'path',
        'state',
        'start',
        'end',
        'extra',
        'engine_kind',
        'fix',
        'message',
        'metadata',
        'severity',
        'lines',
        'metavars',
        'is_ignored',
        'fingerprint',
      ]) {
        expect(Object.hasOwn(result, field), `${field} missing`).toBe(true);
      }
      expect(result.check_id).toBe(finding.rule ?? finding.scanner);
      expect(result.path).toBe(finding.location?.file ?? null);
      expect(result.state).toBe(finding.state);
      expect(result.fingerprint).toBe(finding.id);
      expect(result.start).toEqual({ line: finding.location?.line ?? null, col: finding.location?.column ?? null });
      expect(result.end).toEqual(result.start);
      expect(result.metavars).toEqual({});
      expect(result.is_ignored).toBe(finding.suppression !== null);
      expect(result.extra.message).toBe(finding.message);
      expect(result.extra.severity).toBe(finding.severity);
      expect(result.lines).toBe(finding.excerpt ?? null);
      expect(result.fix).toBe(finding.remediation ?? null);
    }
    expect(projected.errors.map((entry) => entry.scanner)).toEqual(['bandit', 'semgrep']);
    expect(projected.errors[0]?.status).toBe('failed');
    expect(projected.errors[1]?.status).toBe('skipped');
  });
});

describe('SARIF result fields', () => {
  it('gives every result fingerprints, a location, a message, properties and a rule id', async () => {
    const document = await suppressedDocument();
    const sarif = JSON.parse(renderReport(document, 'sarif').body) as {
      runs: Array<{ results: Array<Record<string, any>> }>;
    };
    const results = sarif.runs[0]?.results ?? [];
    expect(results).toHaveLength(document.findings.length);
    for (const [index, finding] of document.findings.entries()) {
      const result = results[index] as Record<string, any>;
      expect(result.ruleId).toBeTruthy();
      expect(result.message?.text).toBe(finding.message);
      expect(result.fingerprints?.['arniko/finding/2']).toBe(finding.id);
      expect(typeof result.partialFingerprints?.['arniko/finding/v2']).toBe('string');
      expect(result.properties?.['arniko/state']).toBe(finding.state);
      expect(result.properties?.['arniko/severity']).toBe(finding.severity);
      if (finding.location) {
        expect(result.locations?.[0]?.physicalLocation?.artifactLocation?.uri).toBeTruthy();
        expect(result.locations?.[0]?.physicalLocation?.region?.startLine).toBe(finding.location.line);
      }
    }
  });
});

describe('the registry table', () => {
  it('names a schema for the formats that have one', () => {
    const withSchema = FORMAT_NAMES.filter((format) => FORMATS[format].schema);
    expect(withSchema).toEqual(['json', 'sarif', 'junit']);
  });

  it('sends machine output to stdout and the table and text to the terminal', () => {
    for (const format of FORMAT_NAMES) {
      const expected = !['table', 'text'].includes(format);
      expect(FORMATS[format].machineReadable, format).toBe(expected);
    }
  });
});
