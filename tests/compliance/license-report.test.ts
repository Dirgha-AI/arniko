/**
 * The rendered report: counts by class, and one table row per component that
 * carries both expressions. The Markdown artefact is what a reviewer files, so
 * the assertions are on its text rather than on the object it came from.
 */

import { describe, expect, it } from 'vitest';
import { analyzeLicenses } from '../../src/compliance/license/analyze.js';
import { defaultLicensePolicy, evaluateLicensePolicy } from '../../src/compliance/license/policy.js';
import {
  renderLicenseJson,
  renderLicenseMarkdown,
  renderLicenseSummary,
  renderLicenseTable,
} from '../../src/compliance/license/report.js';
import { fromSbomDocument } from '../../src/compliance/license/sbom-input.js';

const now = new Date('2026-06-01T00:00:00.000Z');

function fixtureReport() {
  return analyzeLicenses(
    fromSbomDocument(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        version: 1,
        metadata: {
          component: { type: 'application', name: 'render-app', version: '1.0.0', purl: 'pkg:npm/render-app@1.0.0' },
        },
        components: [
          {
            type: 'library',
            name: 'mit-lib',
            version: '1.0.0',
            purl: 'pkg:npm/mit-lib@1.0.0',
            licenses: [{ license: { id: 'MIT' } }],
          },
          {
            type: 'library',
            name: 'gpl-lib',
            version: '2.0.0',
            purl: 'pkg:npm/gpl-lib@2.0.0',
            licenses: [{ license: { id: 'GPL-3.0' } }],
          },
          {
            type: 'library',
            name: 'odd-lib',
            version: '3.0.0',
            purl: 'pkg:npm/odd-lib@3.0.0',
            licenses: [{ license: { id: 'MIT | Apache-2.0' } }],
          },
        ],
      },
      'fixture.json',
    ),
  );
}

describe('summary', () => {
  it('names every class with its count, never a bare number', () => {
    const report = fixtureReport();
    const decision = evaluateLicensePolicy(report, defaultLicensePolicy(), { now });
    const summary = renderLicenseSummary(report, decision);
    expect(summary).toContain('Licence compliance: render-app@1.0.0');
    expect(summary).toContain('permissive 1');
    expect(summary).toContain('copyleft 1');
    expect(summary).toContain('malformed 1');
    expect(summary).toContain('Policy (built-in): violation (exit 1)');
  });
});

describe('table', () => {
  it('shows the exceptions by default and hides permissive rows', () => {
    const table = renderLicenseTable(fixtureReport());
    expect(table).toContain('gpl-lib@2.0.0');
    expect(table).toContain('odd-lib@3.0.0');
    expect(table).not.toContain('mit-lib@1.0.0');
    expect(table).toContain('1 permissive component not shown');
  });

  it('lists every component with --all', () => {
    const table = renderLicenseTable(fixtureReport(), { all: true });
    expect(table).toContain('mit-lib@1.0.0');
    expect(table).not.toContain('not shown');
  });
});

describe('markdown', () => {
  it('carries the counts by class and scope', () => {
    const markdown = renderLicenseMarkdown(fixtureReport());
    expect(markdown).toContain('# Licence report: render-app@1.0.0');
    expect(markdown).toContain('| copyleft | 1 | 0 | 1 |');
    expect(markdown).toContain('| malformed | 1 | 0 | 1 |');
  });

  it('prints the normalized and the original expression on every row', () => {
    const markdown = renderLicenseMarkdown(fixtureReport());
    expect(markdown).toContain('| gpl-lib@2.0.0 | runtime | copyleft (deprecated) | GPL-3.0-only | GPL-3.0 |');
  });

  it('escapes a pipe so the table keeps its columns', () => {
    const markdown = renderLicenseMarkdown(fixtureReport());
    expect(markdown).toContain('MIT \\| Apache-2.0');
  });

  it('adds the policy section when a decision is given', () => {
    const report = fixtureReport();
    const decision = evaluateLicensePolicy(report, defaultLicensePolicy(), { now });
    const markdown = renderLicenseMarkdown(report, decision);
    expect(markdown).toContain('## Policy');
    expect(markdown).toContain('**violation** (exit 1)');
    expect(markdown).toContain('| deny | gpl-lib@2.0.0 |');
  });
});

describe('json', () => {
  it('round-trips the report and the decision', () => {
    const report = fixtureReport();
    const decision = evaluateLicensePolicy(report, defaultLicensePolicy(), { now });
    const parsed = JSON.parse(renderLicenseJson(report, decision)) as {
      report: { schema: string; counts: { components: number } };
      decision: { schema: string; exitCode: number };
    };
    expect(parsed.report.schema).toBe('arniko.license-report/1');
    expect(parsed.report.counts.components).toBe(3);
    expect(parsed.decision.schema).toBe('arniko.license-decision/1');
    expect(parsed.decision.exitCode).toBe(1);
  });
});
