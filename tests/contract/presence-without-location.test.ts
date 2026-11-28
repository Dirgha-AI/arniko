/**
 * A finding with no code location carries presence, not an analysis failure.
 *
 * A package advisory, an IaC misconfiguration, a secret in a manifest: there is
 * no function to trace and no path to deny. Before this, the graph answered
 * "there is no place to ask about" with `inconclusive`, which J0 turned into
 * `unknown` — so on this repository's own corpus five of eight scanners reported
 * 100% `unknown` while finding exactly what they were built to find. `unknown`
 * is a statement about the analysis; reachability not applying is a statement
 * about the finding, and the two are counted apart.
 */

import { describe, expect, it } from 'vitest';
import { assertContractDocument } from '../../src/contract/validate.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ReachabilityProvider } from '../../src/judge/types.js';

const ADVISORY: ContractFindingInput = {
  tool: 'grype',
  severity: 'high',
  title: 'CVE-2026-0001 in lodash',
  description: 'lodash 4.17.15 is affected by CVE-2026-0001',
  message: 'CVE-2026-0001 in lodash 4.17.15',
};

const IN_CODE: ContractFindingInput = {
  tool: 'opengrep',
  severity: 'high',
  title: 'command injection',
  description: 'user input reaches a shell',
  message: 'user input reaches a shell',
  file: 'src/run.ts',
  line: 12,
  ruleId: 'arniko.command-injection.typescript',
};

const provider: ReachabilityProvider = {
  id: 'test-graph',
  version: '1.0.0',
  async probe(query) {
    if (!query.file || query.line === null) {
      return {
        status: 'not_located',
        analysisId: 'analysis-1',
        reason: 'the finding records no file and line, so no code path can be located or denied',
      };
    }
    return { status: 'not_modelled', analysisId: 'analysis-1', reason: 'no sink model for this class' };
  },
};

async function document(): Promise<Awaited<ReturnType<typeof normaliseScan>>> {
  return normaliseScan(
    {
      scanId: 'presence-fixture',
      status: 'completed',
      target: 'fixture',
      findings: [ADVISORY, IN_CODE],
      scanners: [
        { tool: 'grype', status: 'completed', durationMs: 10, findings: 1 },
        { tool: 'opengrep', status: 'completed', durationMs: 20, findings: 1 },
      ],
      startedAt: new Date('2026-11-24T09:00:00.000Z'),
      completedAt: new Date('2026-11-24T09:00:01.000Z'),
      durationMs: 1000,
      error: null,
      engineVersion: '0.3.0',
    },
    new JudgementProtocol({ reachability: provider }),
  );
}

describe('a finding the code analysis was never asked about', () => {
  it('is present, supported by the reason, and never unknown', async () => {
    const result = await document();
    const advisory = result.findings.find((finding) => finding.scanner === 'grype');
    expect(advisory?.state).toBe('present');
    expect(advisory?.stateSupport.kind).toBe('presence_without_location');
    expect(advisory?.stateSupport.ref).toContain('no file and line');
    expect(result.states.unknown).toBe(0);
  });

  it('is counted apart from the findings the graph answered', async () => {
    const result = await document();
    expect(result.coverage.notLocated).toBe(1);
    // The one finding with a location is the one the analysis had an answer for,
    // and that answer is `present` on the scanner's word.
    const inCode = result.findings.find((finding) => finding.scanner === 'opengrep');
    expect(inCode?.state).toBe('present');
    expect(inCode?.stateSupport.kind).toBe('scanner_output');
  });

  it('validates: the support kind is in the contract, not invented by the writer', async () => {
    const result = await document();
    expect(() => assertContractDocument(result)).not.toThrow();
  });
});
