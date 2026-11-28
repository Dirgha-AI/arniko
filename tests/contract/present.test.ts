/**
 * The presentation contract, as tests.
 *
 * A presenter that emits a bare severity, or calls a scan "clean" without
 * naming the subset it analysed, has to fail. `findViolations` is what every
 * presenter runs on its own output, so these tests hold the checker and the
 * renderers to the same spec: the checker catches the forbidden forms, and the
 * renderers never produce them.
 */

import { describe, expect, it } from 'vitest';
import {
  PresentationViolation,
  assertPresentable,
  coverageLine,
  findViolations,
  findingLines,
  headline,
  renderPath,
  renderPullRequestComment,
  renderTable,
  verdictSentence,
} from '../../src/contract/present.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput, documentForState, providerReturning, REACHABLE, SCANNERS } from './fixtures.js';

const reachable = async (): Promise<ContractDocument> =>
  normaliseScan(baseInput(), new JudgementProtocol({ reachability: providerReturning(REACHABLE) }));

describe('the forbidden forms', () => {
  it('rejects a bare severity', () => {
    expect(findViolations('critical')).not.toEqual([]);
    expect(findViolations('3 findings: 1 high, 2 medium')).not.toEqual([]);
  });

  it('accepts a severity that travels with its state and confidence', () => {
    expect(findViolations('Reachable, high severity, medium confidence: SQL injection at src/db.ts:12.')).toEqual([]);
  });

  it('rejects the word clean without a named subset', () => {
    expect(findViolations('The scan is clean.')).not.toEqual([]);
    expect(findViolations('No findings in the analysed subset: 3 of 3 scanners completed.')).toEqual([]);
  });

  it('rejects urgency, alarm wording, exclamation marks and emoji', () => {
    expect(findViolations('Act immediately on this finding.')).not.toEqual([]);
    expect(findViolations('A critical vulnerability was found.')).not.toEqual([]);
    expect(findViolations('Reachable, high severity, low confidence: one finding at src/db.ts:1!')).not.toEqual([]);
    expect(findViolations('Present, low severity, low confidence: one finding at src/db.ts:1 ✅')).not.toEqual([]);
  });

  it('makes a bad presenter fail rather than print', () => {
    expect(() => assertPresentable('CRITICAL: hardcoded secret')).toThrow(PresentationViolation);
    expect(() => assertPresentable('Nothing to see: the repository is clean')).toThrow(PresentationViolation);
  });
});

describe('sentence order: verdict, then path, then fix', () => {
  it('starts with the verdict and the evidence for it', async () => {
    const document = await reachable();
    const finding = document.findings.find((entry) => entry.title === 'SQL injection');
    expect(finding).toBeDefined();
    const sentence = verdictSentence(finding as NonNullable<typeof finding>);

    expect(sentence.startsWith('Reachable, high severity, medium confidence:')).toBe(true);
    expect(sentence).toContain('src/db.ts:12');
  });

  it('puts the path before the fix, and keeps the fix last', async () => {
    const document = await reachable();
    const finding = document.findings.find((entry) => entry.title === 'SQL injection');
    const lines = findingLines(finding as NonNullable<typeof finding>);

    expect(lines[0]).toMatch(/^Reachable/);
    expect(lines[1]).toMatch(/^Path: handle_request \(src\/api\.ts:10\) → build_query \(src\/db\.ts:12\)\.$/);
    expect(lines[2]).toMatch(/^Fix:/);
    expect(lines).toHaveLength(3);
  });

  it('collapses a long path to its ends for a narrow surface', () => {
    const rendered = renderPath(
      {
        inferredEdges: 0,
        hops: [
          { qualifiedName: 'handle_request', file: 'src/api.ts', line: 10, inference: 'static', bindingId: null },
          { qualifiedName: 'validate', file: 'src/validate.ts', line: 4, inference: 'static', bindingId: null },
          { qualifiedName: 'build_query', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
        ],
        sinkConfirmed: true,
      },
      { collapse: true },
    );

    expect(rendered).toBe('handle_request (src/api.ts:10) → … (1 hop) → build_query (src/db.ts:12)');
  });

  it('marks the hops a binder proposed, so a reader sees which edges are inferred', () => {
    const rendered = renderPath({
      hops: [
        { qualifiedName: 'handle_request', file: 'src/api.ts', line: 10, inference: 'static', bindingId: null },
        {
          qualifiedName: 'PostgresDialect.createColumn',
          file: 'src/dialect/postgres.ts',
          line: 18,
          inference: 'inferred',
          bindingId: 'bind_0123456789abcdef',
        },
        { qualifiedName: 'build_query', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
      ],
      sinkConfirmed: true,
      inferredEdges: 1,
    });

    expect(rendered).toBe(
      'handle_request (src/api.ts:10) → PostgresDialect.createColumn (src/dialect/postgres.ts:18) (inferred edge) → build_query (src/db.ts:12)',
    );
    expect(findViolations(rendered)).toEqual([]);
  });

  it('says what to do when a state is not actionable', async () => {
    const unreachable = await documentForState('unreachable');
    const lines = findingLines(unreachable.findings[0] as NonNullable<ContractDocument['findings'][0]>);

    expect(lines[0]).toMatch(/^Unreachable/);
    expect(lines.at(-1)).toMatch(/^Fix: nothing to do\./);
  });
});

describe('the checks judge prose, not the values it echoes', () => {
  it('renders a finding whose path contains the word clean', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            tool: 'opengrep',
            severity: 'medium',
            title: 'Unescaped output',
            description: 'User input reaches the template',
            message: 'Unescaped output: User input reaches the template',
            file: 'src/clean.ts',
            line: 8,
          },
        ],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 4, findings: 1 }],
      }),
      new JudgementProtocol(),
    );

    expect(renderTable(document)).toContain('src/clean.ts:8');
    expect(renderPullRequestComment(document)).toContain('src/clean.ts:8');
  });

  it('renders a scanner remediation written in its own voice', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            tool: 'trufflehog',
            severity: 'critical',
            title: 'Verified AWS key',
            description: 'A live key is committed',
            message: 'Verified AWS key: A live key is committed',
            file: 'app/billing.env',
            line: 1,
            remediation: 'Immediately rotate this key. URGENT: revoke it, then audit access logs.',
          },
        ],
        scanners: [{ tool: 'trufflehog', status: 'completed', durationMs: 9, findings: 1 }],
      }),
      new JudgementProtocol(),
    );

    const comment = renderPullRequestComment(document);
    expect(comment).toContain('Immediately rotate this key.');
    expect(comment).not.toContain('not shown here');
  });
});

describe('denominators, not absolutes', () => {
  it('counts the scanners that completed and names the ones that did not', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const line = coverageLine(document);

    expect(line).toContain('2 of 4 scanners completed');
    expect(line).toContain('trivy (skipped, binary missing)');
    expect(line).toContain('bandit (failed, exit nonzero)');
    expect(findViolations(line)).toEqual([]);
  });

  it('names the gap a completed scanner reported', async () => {
    // A scanner that finished its run can still have left work undone — a file it
    // could not read, a resource it could not decide. "1 of 1 scanners completed"
    // on its own reads as a completed analysis.
    const scanners = [
      {
        tool: 'custom',
        status: 'completed' as const,
        durationMs: 1,
        findings: 0,
        reason: 'ACME_PUBLIC_BUCKET_ACL left 1 decision(s) unresolved',
      },
    ];
    const document = await normaliseScan(baseInput({ findings: [], scanners }), new JudgementProtocol());

    const line = coverageLine(document);
    expect(line).toContain('1 of 1 scanners completed');
    expect(line).toContain('Completed with a gap: custom');
    expect(line).toContain('1 decision(s) unresolved');
  });

  it('never says clean when nothing was found', async () => {
    const document = await normaliseScan(
      baseInput({ findings: [], scanners: SCANNERS.slice(2, 3) }),
      new JudgementProtocol(),
    );
    const text = `${headline(document)}\n${coverageLine(document)}`;

    expect(text).toContain('No findings in the analysed subset');
    expect(text).toContain('0 of 1 scanners completed');
    expect(text.toLowerCase()).not.toContain('clean');
    expect(findViolations(text)).toEqual([]);
  });
});

describe('the surfaces', () => {
  it('renders a CLI table whose every row is a complete claim', async () => {
    const document = await reachable();
    const table = renderTable(document);

    expect(table.split('\n')[0]).toContain('STATE');
    expect(table.split('\n')[0]).toContain('CONFIDENCE');
    // One row per finding, each carrying state, severity and confidence.
    const rows = table.split('\n').filter((line) => /^(Exploitable|Reachable|Present|Unreachable|Not applicable|Unknown) /.test(line));
    expect(rows).toHaveLength(document.findings.length);
    for (const row of rows) {
      expect(row).toContain('severity');
      expect(row).toContain('confidence');
    }
  });

  it('renders a pull request comment with five findings at most and an exact count', async () => {
    const findings = Array.from({ length: 8 }, (_value, index) => ({
      tool: 'opengrep',
      severity: 'medium' as const,
      title: `Finding ${index + 1}`,
      description: 'Something to look at',
      message: `Finding ${index + 1}: Something to look at`,
      file: `src/file${index + 1}.ts`,
      line: index + 1,
    }));

    const document = await normaliseScan(baseInput({ findings }), new JudgementProtocol());
    const comment = renderPullRequestComment(document, { fixUrl: 'https://arniko.dev/fix' });

    expect(comment.match(/^\d+\. /gm)).toHaveLength(5);
    expect(comment).toContain('3 more findings are not shown here');
    expect(findViolations(comment)).toEqual([]);
  });

  it('carries one finding in the comment when there is only one', async () => {
    const document = await reachable();
    const comment = renderPullRequestComment(document);

    expect(comment).toContain('Reachable, high severity, medium confidence');
    expect(comment).toContain('Path: handle_request');
    expect(comment).not.toContain('not shown here');
  });
});
