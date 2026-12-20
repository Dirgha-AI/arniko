/**
 * The dashboard: the sections a reader needs, and the escaping that keeps a
 * finding's own text from becoming markup.
 *
 * A finding title, a file path and a package name all come from a scanner, and a
 * scanner reads a target someone else wrote. So the test puts a tag in each one
 * and requires the page to show it as text.
 */

import { describe, expect, it } from 'vitest';
import { renderDashboard } from '../../src/aggregate/dashboard.js';
import type { AggregateRun } from '../../src/aggregate/types.js';
import { makeFinding, makeRun } from './fixtures.js';

const GENERATED = '2026-12-19T12:00:00.000Z';

const evil = makeFinding({
  id: 'agg_evil',
  ruleId: 'CVE-2024-0001"><script>alert(1)</script>',
  title: '<script>alert("title")</script>',
  message: '"><img src=x onerror=alert(1)>',
  package: 'pkg:npm/<b>bad</b>@1',
  location: { file: 'src/<svg onload=alert(1)>.ts', line: 4, column: null },
  severity: 'critical',
});

const suppressed = makeFinding({
  id: 'agg_suppressed',
  ruleId: 'CVE-2024-1234',
  title: 'Prototype pollution',
  message: 'lodash is vulnerable',
  package: 'pkg:npm/left-pad@1.0.0',
  severity: 'high',
  suppressions: [
    {
      kind: 'vex',
      source: 'vex:supplier.json/0',
      status: 'not_affected',
      justification: 'code_not_reachable',
      vulnerabilityId: 'CVE-2024-1234',
      product: 'pkg:npm/left-pad@1.0.0',
      recordedAt: '2026-12-01T00:00:00.000Z',
    },
  ],
});

const runs: AggregateRun[] = [
  makeRun('run_1', [evil]),
  makeRun('run_2', [evil, suppressed], { producers: [{ name: 'scanner', version: '1', informationUri: null }] }),
];

describe('the static dashboard', () => {
  const html = renderDashboard(runs, ['line 3 is not JSON, so it was not read'], {
    generatedAt: GENERATED,
    from: 'run_1',
    to: 'run_2',
  });

  it('carries the summary, diff, VEX and runs sections', () => {
    for (const id of ['summary', 'diff', 'vex', 'runs']) {
      expect(html).toContain(`id="${id}"`);
    }
    expect(html).toContain('VEX-suppressed (1)');
    expect(html).toContain('2 run(s)');
    expect(html).toContain('1 added');
    expect(html).toContain('line 3 is not JSON');
  });

  it('is self-contained: no external asset and no script at all', () => {
    expect(html).toMatch(/<style>/);
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<link\b/i);
    expect(html).not.toMatch(/<(img|svg|iframe)\b/i);
    expect(html).not.toMatch(/https?:\/\//);
  });

  it('escapes every untrusted field', () => {
    expect(html).not.toContain('<script>alert');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('<b>bad</b>');
    expect(html).not.toContain('<svg onload');
    expect(html).toContain('&lt;script&gt;alert');
    expect(html).toContain('&quot;&gt;&lt;img src=x');
    expect(html).toContain('pkg:npm/&lt;b&gt;bad&lt;/b&gt;@1');
  });

  it('gives every table a caption and scoped headers', () => {
    const tables = html.match(/<table>/g) ?? [];
    const captions = html.match(/<caption>/g) ?? [];
    expect(tables.length).toBeGreaterThan(0);
    expect(captions.length).toBe(tables.length);
    expect(html).toContain('scope="col"');
    expect(html).toContain('scope="row"');
  });

  it('says an empty history is empty instead of rendering a confident zero', () => {
    const empty = renderDashboard([], [], { generatedAt: GENERATED });
    expect(empty).toContain('No run is stored.');
    expect(empty).toContain('A diff needs two runs');
    expect(empty).toContain('No finding is suppressed by a VEX statement');
  });

  it('names a run that did not complete at the top, not in a footnote', () => {
    const incomplete = renderDashboard([makeRun('run_x', [], { complete: false })], [], {
      generatedAt: GENERATED,
    });
    expect(incomplete).toContain('1 run(s) did not complete');
    expect(incomplete).toContain('did not complete');
  });
});
