/**
 * One finding, written the way a scanner would report it.
 *
 * A literal is enough here and a scan is not: these tests are about how a
 * document is rendered, and every field they touch is one the schema fixes. The
 * documents the pipeline produces are exercised in `diagnostics.test.ts`, which
 * builds them through `normaliseScan`.
 */

import type { ContractFinding, FindingState } from '../../src/contract/types.js';

const DIGEST = `sha256:${'a'.repeat(64)}`;

export interface FindingOptions {
  state?: FindingState;
  severity?: ContractFinding['severity'];
  cwe?: string | null;
  line?: number | null;
  file?: string;
  title?: string;
  suppression?: ContractFinding['suppression'];
  path?: ContractFinding['path'];
}

/** A finding in `present`, with the evidence that state requires. */
export function contractFinding(options: FindingOptions = {}): ContractFinding {
  const state = options.state ?? 'present';
  const base = {
    id: 'fnd_0123456789abcdef',
    scanner: 'opengrep',
    rule: 'arniko.sql-injection',
    severity: options.severity ?? 'high',
    title: options.title ?? 'SQL injection',
    message: 'User input concatenated into a query',
    location: {
      file: options.file ?? 'src/db.ts',
      line: options.line === undefined ? 12 : options.line,
      column: null,
    },
    path: options.path ?? null,
    excerpt: null,
    remediation: 'Parameterise the query.',
    cwe: options.cwe === undefined ? 'CWE-89' : options.cwe,
    owasp: null,
    category: null,
    ruleSource: {
      id: 'arniko-core-javascript',
      origin: 'first-party' as const,
      licence: 'MPL-2.0',
      redistributable: true,
      commercialUse: true,
      ref: 'rules/first-party',
    },
    judgement: {
      verdict: state,
      confidence: 'high' as const,
      rule:
        state === 'reachable'
          ? ('graph_reachable' as const)
          : state === 'unreachable'
            ? ('j0_veto' as const)
            : state === 'unknown'
              ? ('unanalysed' as const)
              : state === 'not_applicable'
                ? ('exclusion_rule' as const)
                : state === 'exploitable'
                  ? ('executable_proof' as const)
                  : ('scanner_reported' as const),
      evidence: [{ kind: 'scanner_output' as const, ref: 'arniko.sql-injection' }],
      model: { agreement: 'none' as const, verdict: null, dissent: [] },
      disagreement: null,
      judges: [{ id: 'J0', kind: 'deterministic' as const, version: '1', promptHash: DIGEST, responseHash: DIGEST, verdict: state, confidence: 'high' as const, evidence: [], discarded: false, discardedReason: null }],
    },
    suppression: options.suppression ?? null,
  };

  switch (state) {
    case 'exploitable':
      return { ...base, state, stateSupport: { kind: 'executable_proof', ref: 'proof:run-1' } };
    case 'reachable':
      return {
        ...base,
        state,
        path: options.path ?? {
          hops: [
            { qualifiedName: 'handleRequest', file: 'src/api.ts', line: 10, inference: 'static', bindingId: null },
            { qualifiedName: 'buildQuery', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
          ],
          sinkConfirmed: true,
          inferredEdges: 0,
        },
        stateSupport: { kind: 'graph_path', ref: 'analysis-1' },
      };
    case 'unreachable':
      return { ...base, path: null, state, stateSupport: { kind: 'graph_analysis', ref: 'analysis-1' } };
    case 'not_applicable':
      return { ...base, state, stateSupport: { kind: 'exclusion_rule', ref: 'policy:exclude-fixtures' } };
    case 'unknown':
      return { ...base, state, stateSupport: { kind: 'unanalysed', ref: 'unknown: file was not indexed' } };
    default:
      return { ...base, state: 'present', stateSupport: { kind: 'scanner_output', ref: 'arniko.sql-injection' } };
  }
}
