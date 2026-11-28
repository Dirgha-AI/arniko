/**
 * The mapping from a contract document to editor diagnostics.
 *
 * Two classes of defect are asserted here, because both have shipped in this
 * repository before.
 *
 * The first is the false clean: a run that did not complete must arrive as an
 * error, and the tests below fail if the server ever publishes nothing for one.
 * The second is a claim the evidence does not support, which in an editor takes
 * the form of a hidden state. A finding that is `unreachable`, `unknown`,
 * `not_applicable` or suppressed still reaches the client, because a filter in
 * the renderer removes a finding as surely as a filter in an adapter.
 *
 * The documents are built through `normaliseScan`, so every finding asserted here
 * is one the real pipeline could produce, not a literal that the schema would
 * reject.
 */

import { describe, expect, it } from 'vitest';
import {
  DIAGNOSTIC_CODES,
  diagnosticsFor,
  findingDiagnostic,
  summariseCoverage,
  type DiagnosticInput,
} from '../../src/lsp/diagnostics.js';
import { findViolations } from '../../src/contract/present.js';
import { echoedValues } from '../../src/lsp/diagnostics.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ContractDocument, FindingState, Severity } from '../../src/contract/types.js';
import type { ScannerReport } from '../../src/types/index.js';
import {
  FINDINGS,
  SCANNERS,
  baseInput,
  evidenceFor,
  providerForState,
} from '../contract/fixtures.js';

const ROOT = '/repo';

async function documentIn(
  state: FindingState,
  overrides: Partial<ContractFindingInput> = {},
  input: { scanners?: ScannerReport[]; status?: ContractDocument['scan']['status'] } = {},
): Promise<ContractDocument> {
  const protocol = new JudgementProtocol({ reachability: providerForState(state) });
  return normaliseScan(
    baseInput({
      findings: [{ ...(FINDINGS[0] as ContractFindingInput), ...overrides, ...evidenceFor(state) }],
      scanners: input.scanners ?? [SCANNERS[0] as ScannerReport],
      ...(input.status ? { status: input.status } : {}),
    }),
    protocol,
  );
}

function inputFor(document: ContractDocument, overrides: Partial<DiagnosticInput> = {}): DiagnosticInput {
  return { document, root: ROOT, openFiles: ['/repo/src/db.ts'], ...overrides };
}

const everyMessage = (input: DiagnosticInput): string[] =>
  [...diagnosticsFor(input).byFile.values()].flat().map((diagnostic) => diagnostic.message);

describe('one diagnostic per finding, with its state', () => {
  const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const expected: Record<FindingState, Record<Severity, number>> = {
    exploitable: { critical: 1, high: 1, medium: 1, low: 1, info: 2 },
    reachable: { critical: 1, high: 1, medium: 2, low: 2, info: 2 },
    present: { critical: 1, high: 2, medium: 2, low: 3, info: 3 },
    unknown: { critical: 1, high: 2, medium: 3, low: 3, info: 4 },
    unreachable: { critical: 2, high: 3, medium: 3, low: 4, info: 4 },
    not_applicable: { critical: 4, high: 4, medium: 4, low: 4, info: 4 },
  };

  for (const state of Object.keys(expected) as FindingState[]) {
    for (const severity of severities) {
      it(`maps ${state} at ${severity} to severity ${expected[state][severity]}`, async () => {
        const document = await documentIn(state, { severity });
        const [diagnostic] = diagnosticsFor(inputFor(document)).byFile.get('/repo/src/db.ts') ?? [];

        expect(diagnostic, `${state} reached no diagnostic, so the editor would hide it`).toBeDefined();
        expect(diagnostic?.severity).toBe(expected[state][severity]);
        expect(diagnostic?.range.start).toEqual({ line: 11, character: 0 });
      });
    }
  }

  it('names the state in the message rather than only the severity', async () => {
    for (const state of ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown'] as const) {
      const document = await documentIn(state);
      const [diagnostic] = diagnosticsFor(inputFor(document)).byFile.get('/repo/src/db.ts') ?? [];
      expect(diagnostic?.message.toLowerCase()).toContain(state.replace('_', ' '));
      // The contract's severity rule: a severity word comes with a state and a confidence.
      expect(diagnostic?.message).toMatch(/confidence/);
      expect(diagnostic?.code).toBe(DIAGNOSTIC_CODES.finding);
    }
  });

  it('keeps a suppressed finding visible, with the reason it was suppressed', async () => {
    const document = await documentIn('present');
    const finding = document.findings[0];
    if (!finding) throw new Error('the fixture produced no finding');
    finding.suppression = {
      kind: 'baseline',
      source: '.arniko-baseline.json#e1',
      reason: 'accepted by the platform team until the rewrite lands',
      acceptedBy: 'platform',
      recordedAt: '2026-11-01T00:00:00.000Z',
      expires: null,
    };
    const [diagnostic] = diagnosticsFor(inputFor(document)).byFile.get('/repo/src/db.ts') ?? [];

    expect(diagnostic?.code).toBe(DIAGNOSTIC_CODES.suppressed);
    expect(diagnostic?.severity).toBe(4);
    expect(diagnostic?.message).toContain('accepted by the platform team');
  });

  it('places a finding with no line nowhere, and counts it in the coverage sentence', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            tool: 'trivy',
            severity: 'high',
            title: 'Vulnerable package',
            description: 'lodash 4.17.20 is affected by CVE-2021-23337',
            message: 'Vulnerable package: lodash',
          },
        ],
        scanners: [{ tool: 'trivy', status: 'completed', durationMs: 10, findings: 1 }],
      }),
      new JudgementProtocol({}),
    );
    const set = diagnosticsFor(inputFor(document));

    expect(set.notice.unplaceable).toBe(1);
    expect(set.notice.state).toBe('partial');
    expect(set.notice.sentence).toContain('no file or no line');
  });
});

describe('what the run did not analyse', () => {
  it('marks a run that checked nothing as an error, not as silence', async () => {
    const document = await normaliseScan(
      baseInput({
        status: 'failed',
        error: 'no scanner completed a scan: opengrep skipped (binary missing)',
        findings: [],
        scanners: [
          { tool: 'opengrep', status: 'skipped', durationMs: 0, findings: 0, reason: 'opengrep: not found on PATH' },
        ],
      }),
      new JudgementProtocol({}),
    );
    const set = diagnosticsFor(inputFor(document));
    const diagnostics = set.byFile.get('/repo/src/db.ts') ?? [];

    expect(set.notice.state).toBe('failed');
    expect(diagnostics.map((diagnostic) => diagnostic.code)).toContain(DIAGNOSTIC_CODES.coverage);
    expect(diagnostics[0]?.severity).toBe(1);
    expect(diagnostics[0]?.message).toContain('did not complete');
    expect(diagnostics[0]?.message).toContain('opengrep');
  });

  it('says a partially covered run is partial, on a file with no findings of its own', async () => {
    const document = await documentIn('present', {}, {
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 },
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
      ],
    });
    const set = diagnosticsFor(inputFor(document, { openFiles: ['/repo/src/unrelated.ts'] }));
    const [diagnostic] = set.byFile.get('/repo/src/unrelated.ts') ?? [];

    expect(set.notice.state).toBe('partial');
    expect(diagnostic?.severity).toBe(2);
    expect(diagnostic?.message).toContain('1 of 2 scanners completed');
    expect(diagnostic?.message).toContain('trivy');
  });

  it('names the time the evidence was gathered, so an old answer cannot read as current', async () => {
    const document = await documentIn('present', {}, {
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 },
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
      ],
    });
    const set = diagnosticsFor(
      inputFor(document, { openFiles: ['/repo/src/unrelated.ts'], analysedAt: '2026-11-24T10:00:00.000Z' }),
    );
    const banner = (set.byFile.get('/repo/src/unrelated.ts') ?? []).find(
      (diagnostic) => diagnostic.code === DIAGNOSTIC_CODES.coverage,
    );

    expect(banner?.message).toContain('Analysed at 2026-11-24T10:00:00.000Z');
  });

  it('keeps quiet when every requested scanner completed and every finding has a place', async () => {
    const document = await documentIn('present');
    const set = diagnosticsFor(inputFor(document, { openFiles: ['/repo/src/unrelated.ts'] }));

    expect(set.notice.state).toBe('complete');
    expect(set.byFile.get('/repo/src/unrelated.ts')).toBeUndefined();
  });

  it('says how many workspace folders were left out', async () => {
    const document = await documentIn('present');
    const notice = summariseCoverage(document, '/repo', 2);

    expect(notice.state).toBe('partial');
    expect(notice.sentence).toContain('one of 3 workspace folders');
    // And the banner that carries it reaches the editor.
    const set = diagnosticsFor(inputFor(document, { extraFolders: 2 }));
    expect(set.notice.sentence).toContain('one of 3 workspace folders');
  });

  it('refuses to place a scan of another tree under this workspace', async () => {
    const elsewhere = await normaliseScan(
      baseInput({
        target: '/srv/other-checkout',
        findings: [FINDINGS[0] as ContractFindingInput],
        scanners: [SCANNERS[0] as ScannerReport],
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    const notice = summariseCoverage(elsewhere, '/repo');

    expect(notice.state).toBe('partial');
    expect(notice.sentence).toContain('/srv/other-checkout');

    const here = await normaliseScan(
      baseInput({ target: '/repo', findings: [], scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 0 }] }),
      new JudgementProtocol({}),
    );
    expect(summariseCoverage(here, '/repo').state).toBe('complete');
  });

  it('counts the findings a policy rule removed', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [FINDINGS[0] as ContractFindingInput],
        scanners: [SCANNERS[0] as ScannerReport],
        policy: [{ ruleId: 'drop-vendor', action: 'suppress', matched: 2 }],
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    const notice = summariseCoverage(document);

    expect(notice.state).toBe('partial');
    expect(notice.policySuppressed).toBe(2);
    expect(notice.sentence).toContain('removed by policy rules');
  });

  it('publishes the file-level reason only when the code analysis ran', async () => {
    const ready = await normaliseScan(
      baseInput({
        findings: [FINDINGS[0] as ContractFindingInput],
        scanners: [SCANNERS[0] as ScannerReport],
        analysis: {
          seen: 5,
          indexed: 1,
          graph: { status: 'ready', reason: null },
          notAnalysed: [
            { reason: 'excluded', files: ['vendor/'], count: 3 },
            { reason: 'parse_failure', files: ['src/broken.ts'], count: 1 },
          ],
        },
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    const set = diagnosticsFor(
      inputFor(ready, { openFiles: ['/repo/src/db.ts', '/repo/vendor/lib/a.ts'] }),
    );

    expect(set.byFile.get('/repo/vendor/lib/a.ts')?.[0]?.code).toBe(DIAGNOSTIC_CODES.notAnalysed);
    expect(set.byFile.get('/repo/src/broken.ts')?.[0]?.message).toContain('could not parse');
    expect(set.byFile.get('/repo/src/broken.ts')?.[0]?.severity).toBe(2);
  });

  it('makes no per-file claim when the graph was never asked', async () => {
    const idle = await normaliseScan(
      baseInput({
        findings: [FINDINGS[0] as ContractFindingInput],
        scanners: [SCANNERS[0] as ScannerReport],
        analysis: {
          seen: 1,
          indexed: 0,
          graph: { status: 'idle', reason: null },
          notAnalysed: [{ reason: 'analysis_not_run', files: ['src/db.ts'], count: 1 }],
        },
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    const set = diagnosticsFor(inputFor(idle, { openFiles: ['/repo/src/db.ts'] }));

    expect(set.byFile.get('/repo/src/db.ts')?.map((diagnostic) => diagnostic.code)).not.toContain(
      DIAGNOSTIC_CODES.notAnalysed,
    );
  });
});

describe('a claim about a line is a claim about the saved file', () => {
  it('warns that a dirty buffer has moved past the analysis, and keeps the findings', async () => {
    const document = await documentIn('present');
    const set = diagnosticsFor(
      inputFor(document, {
        staleFiles: new Map([['/repo/src/db.ts', 'unsaved']]),
        analysedAt: '2026-11-24T10:00:00.000Z',
      }),
    );
    const diagnostics = set.byFile.get('/repo/src/db.ts') ?? [];

    expect(diagnostics.map((diagnostic) => diagnostic.code)).toContain(DIAGNOSTIC_CODES.stale);
    const stale = diagnostics.find((diagnostic) => diagnostic.code === DIAGNOSTIC_CODES.stale);
    expect(stale?.message).toContain('2026-11-24T10:00:00.000Z');
    // The instruction travels with the claim: the person seeing this icon is the
    // one who will not open the documentation.
    expect(stale?.message).toContain('nothing is re-analysed until you save');
    expect(diagnostics.map((diagnostic) => diagnostic.code)).toContain(DIAGNOSTIC_CODES.finding);
  });

  it('says a saved file has moved past the analysis, with different words from an unsaved one', async () => {
    const document = await documentIn('present');
    const set = diagnosticsFor(
      inputFor(document, {
        staleFiles: new Map([['/repo/src/db.ts', 'saved']]),
        analysedAt: '2026-11-24T10:00:00.000Z',
      }),
    );
    const stale = (set.byFile.get('/repo/src/db.ts') ?? []).find(
      (diagnostic) => diagnostic.code === DIAGNOSTIC_CODES.stale,
    );

    expect(stale?.message).toContain('was written after the analysis');
    expect(stale?.message).toContain('Run an analysis to refresh them');
    expect(stale?.message).not.toContain('Unsaved');
  });

  it('says nothing is a result before the first analysis finishes', async () => {
    const document = await documentIn('present');
    const set = diagnosticsFor(inputFor(document, { pending: true }));
    const diagnostics = set.byFile.get('/repo/src/db.ts') ?? [];

    expect(diagnostics.map((diagnostic) => diagnostic.code)).toEqual([DIAGNOSTIC_CODES.pending]);
    expect(diagnostics[0]?.message).toContain('Nothing here is a result yet');
  });

  it('keeps a diagnostic on a file that is not open, because it is a fact about the file', async () => {
    const document = await documentIn('present');
    const set = diagnosticsFor(inputFor(document, { openFiles: [] }));

    // The finding's own file keeps its diagnostic: it is a fact about a file on
    // disk, not about an open buffer.
    expect(set.byFile.get('/repo/src/db.ts')).toHaveLength(1);
  });
});

describe('the presentation contract', () => {
  it('keeps every message readable when the finding text is hostile', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            ...(FINDINGS[0] as ContractFindingInput),
            title: 'Critical vulnerability found! Fix immediately',
            message: 'Critical vulnerability found! Fix immediately',
          },
        ],
        scanners: [
          { tool: 'opengrep', status: 'failed', durationMs: 5, findings: 1, reason: 'boost::filesystem error: !' },
        ],
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    const messages = everyMessage(
      inputFor(document, {
        staleFiles: new Map([['/repo/src/db.ts', 'unsaved']]),
        analysedAt: '2026-11-24T10:00:00.000Z',
      }),
    );

    expect(messages.length).toBeGreaterThan(0);
    for (const message of messages) {
      expect(findViolations(message, { opaque: echoedValues(document) }), message).toEqual([]);
    }
  });

  it('builds a diagnostic for a finding the document sorts last, not only the first', async () => {
    const document = await documentIn('present');
    const finding = document.findings[0];
    if (!finding) throw new Error('the fixture produced no finding');
    const diagnostic = findingDiagnostic({ ...finding, state: 'unreachable', path: null } as typeof finding);

    expect(diagnostic?.message).toContain('Unreachable');
  });
});
