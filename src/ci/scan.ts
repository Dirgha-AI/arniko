/**
 * One tree, scanned, as a contract document.
 *
 * This is the same pipeline `arniko scan` runs — the orchestrator for scanner
 * isolation, the judge protocol for state, the normaliser for the document — with
 * two differences that matter for a comparison:
 *
 * 1. Post-scan policy rules are applied here and not by the orchestrator. The
 *    orchestrator reads `ARNIKO_POLICY_RULES` in its constructor and drops what a
 *    rule suppresses; for a comparison that would let a rule look like a fix. The
 *    variable is cleared around construction and put back immediately, so nothing
 *    else in the process is affected.
 * 2. A scan that never starts is a failure with a reason instead of a poll loop
 *    that never ends.
 */

import { isAbsolute, relative, sep } from 'node:path';
import { ScanOrchestrator } from '../orchestrator.js';
import { openScanGraph, type GraphMode } from '../graph/scan.js';
import { normaliseScan } from '../contract/normalise.js';
import { JudgementProtocol } from '../judge/protocol.js';
import type { ContractDocument } from '../contract/types.js';
import type { Finding } from '../orchestrator.js';
import type { PolicyRule } from '../detectors/ruleEngine.js';
import { executionFromScan } from './execution.js';
import { applyRulesForCi, type RuleApplication } from './rules.js';
import { excludeTestPathFindings } from '../triage/testPaths.js';
import { excludeNonSecurityCryptoFindings, targetSourceReader } from '../triage/cryptoRole.js';
import { excludePublicClientKeyFindings } from '../triage/publicClientKeys.js';
import { excludeDevDependencyFindings } from '../dependencies/findings.js';

export interface ScanTreeOptions {
  /** Absolute path to the materialised tree. */
  target: string;
  /** Which side's native source failures this scan contributes. */
  side?: 'base' | 'head';
  tools: string[];
  graph: GraphMode;
  scanId: string;
  /** Policy rules to apply after the scanners report. Empty means none. */
  rules: PolicyRule[];
  /** How long to wait for the scanners, in milliseconds. */
  timeoutMs?: number;
  /** Judge findings in test and fixture paths instead of excluding them. */
  includeTests?: boolean;
  /** Judge development-only dependency findings instead of excluding them. */
  includeDev?: boolean;
}

export interface ScanTreeResult {
  document: ContractDocument;
  applied: RuleApplication[];
  /** Native per-source failure evidence, from the adapter's structured report. */
  execution: { errors: ReturnType<typeof executionFromScan>['errors'] };
}

const POLL_MS = 200;
const DEFAULT_TIMEOUT_MS = 30 * 60 * 1000;
/** How long the orchestrator may take to register a scan id before it is stuck. */
const START_GRACE_MS = 10_000;

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Findings name files relative to the tree they were scanned in.
 *
 * Most adapters do. Bandit reports the absolute path it was given, which breaks
 * two things at once: the comparison against git's paths, and the SARIF
 * artifact location, which code scanning will not accept as absolute. Rewriting
 * the location against the scanned root fixes both, and is done before judging so
 * the reachability probe looks up the same path the graph indexed.
 */
export function relativeFindings(findings: Finding[], root: string): Finding[] {
  return findings.map((finding) => {
    if (typeof finding.file !== 'string' || !isAbsolute(finding.file)) return finding;
    const path = relative(root, finding.file);
    // A finding outside the tree is left as it is: the absolute path is the
    // honest answer, and inventing a relative one would place it somewhere it is
    // not.
    if (path === '' || path.startsWith('..')) return finding;
    return { ...finding, file: path.split(sep).join('/') };
  });
}

export async function scanTree(options: ScanTreeOptions): Promise<ScanTreeResult> {
  const graph = openScanGraph({ target: options.target, mode: options.graph });

  const inherited = process.env.ARNIKO_POLICY_RULES;
  delete process.env.ARNIKO_POLICY_RULES;
  let orchestrator: ScanOrchestrator;
  try {
    orchestrator = new ScanOrchestrator({
      tools: options.tools,
      target: options.target,
      concurrency: 3,
      scanners: {
        dependencies: { enabled: true, config: { includeTests: options.includeTests === true } },
      },
      ...(graph ? { graph } : {}),
    });
  } finally {
    if (inherited !== undefined) process.env.ARNIKO_POLICY_RULES = inherited;
  }

  orchestrator.start();

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;
  const started = Date.now();
  let state = orchestrator.getState();
  while (state.status === 'running') {
    if (state.scanId === null && Date.now() - started > START_GRACE_MS) {
      throw new Error('the scan engine never registered a scan, so no scanner was started');
    }
    if (Date.now() > deadline) {
      throw new Error(`the scan did not finish within ${Math.round(timeoutMs / 1000)}s`);
    }
    await sleep(POLL_MS);
    state = orchestrator.getState();
  }

  const { findings: judged, applied } = applyRulesForCi(
    relativeFindings(state.findings as Finding[], options.target),
    options.rules,
  );
  // A finding in a test or fixture path is excluded by default, as in `scan`:
  // it stays in the document as `not_applicable` with the `test-path` rule.
  // A weak-crypto finding in a demonstrably non-security role is excluded by
  // the `crypto-role` rule, as in `scan`: it stays in the document as
  // `not_applicable` with the exclusion named.
  // A public client key is excluded by the `public-client-key` rule, as in
  // `scan`: it stays in the document as `not_applicable` with the exclusion named.
  const readSource = targetSourceReader(options.target, 'path');
  const findings = excludeDevDependencyFindings(
    excludePublicClientKeyFindings(
      excludeNonSecurityCryptoFindings(
        excludeTestPathFindings(judged, options.includeTests),
        readSource,
      ),
      readSource,
    ),
    options.includeDev === true,
  );

  const document = await normaliseScan(
    {
      scanId: options.scanId,
      status: state.status === 'completed' ? 'completed' : 'failed',
      target: options.target,
      findings,
      scanners: state.scanners,
      scannerVersions: state.scannerVersions,
      startedAt: state.startedAt,
      completedAt: state.completedAt,
      durationMs: state.durationMs,
      error: state.error ?? null,
    },
    new JudgementProtocol(graph ? { reachability: graph } : {}),
  );

  return {
    document,
    applied,
    execution: executionFromScan({
      status: state.status === 'completed' ? 'completed' : 'failed',
      ...(state.error ? { error: state.error } : {}),
      scanners: state.scanners,
    }, options.side),
  };
}
