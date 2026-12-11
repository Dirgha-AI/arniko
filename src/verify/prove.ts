/**
 * `scan --prove`: executable proof, on request only.
 *
 * A scan reports `reachable` and stops there. It does not run payloads against
 * the tree it was pointed at, because that is a different kind of tool: a bank
 * or a grid operator is entitled to the answer "nothing executes unless you asked
 * it to". `--prove` is the asking.
 *
 * Three limits make the request bounded rather than open-ended:
 *
 * - only findings whose value path the graph *proved* are attempted, so a
 *   container is never spent on a call path alone;
 * - only CWEs with a template are attempted, because a template that does not
 *   exist cannot prove anything;
 * - a cap on how many run, and a wall-clock limit for each, with the count of
 *   what was attempted and what the cap left out printed where a user reads it.
 *
 * A proof that does not execute proves nothing. A `not-reproducible` or
 * `inconclusive` record leaves the finding exactly as the scan found it —
 * `reachable`, not `exploitable`.
 */

import { randomUUID } from 'crypto';
import type { ReachabilityProvider } from '../judge/types.js';
import { SUPPORTED_CWES, type ProofRecord, type SupportedCwe } from './types.js';
import { normaliseCwe, verifyFinding } from './verifier.js';

/** The finding fields this pass reads and writes. */
export interface ProvableFinding {
  file?: string;
  line?: number;
  cwe?: string;
  tool?: string;
  title?: string;
  rule?: string;
  proof?: { kind: 'executable_proof'; ref: string };
}

export interface ProveOptions {
  /** The repository the findings point into. */
  target: string;
  /** Attempt at most this many proofs. */
  limit: number;
  /** Wall-clock limit for each sandboxed run. */
  timeoutMs: number;
  /** The graph, when the scan has one. Proof is only attempted on a proven path. */
  provider?: ReachabilityProvider | null;
  /** The verifier, for callers that need to drive this without a container. */
  verify?: typeof verifyFinding;
}

export interface ProveOutcome {
  /** Findings with a location and a CWE some template covers. */
  candidates: number;
  attempted: number;
  proven: number;
  notReproducible: number;
  inconclusive: number;
  /** Candidates the cap left unattempted. */
  skippedForCap: number;
  /** Findings in a CWE with no template. */
  unsupportedCwe: number;
  /**
   * Attempts that finished after a newer pass over the same finding was
   * invoked: counted in `attempted`, in no verdict bucket, attached
   * nothing. Absent (not 0) when none — see proveLine.
   */
  superseded?: number;
  /** Why nothing was attempted, when nothing was. */
  reason?: string;
}

/**
 * Generation of the most recently invoked prove pass per finding object.
 * Identity-keyed and weak: entries die with the finding, frozen findings
 * work as keys, and nothing enumerable ever lands on the finding — so the
 * generation cannot reach Object.keys, JSON, structuredClone, or the
 * findings/2 document (whose fields are built explicitly in
 * contract/normalise.ts regardless). See R4-EPOCH-GUARD-DESIGN-2026-12-11.md §4.1.
 */
const proofGenerations = new WeakMap<object, number>();

function beginProofGeneration(finding: ProvableFinding): number | undefined {
  if (typeof finding !== 'object' || finding === null) return undefined;
  const generation = (proofGenerations.get(finding) ?? 0) + 1;
  proofGenerations.set(finding, generation);
  return generation;
}

function isCurrentProofGeneration(finding: ProvableFinding, generation: number | undefined): boolean {
  // `undefined` only for non-object findings, which carry no identity to
  // guard (and which the loop already skips at the file/line check).
  return generation === undefined || proofGenerations.get(finding) === generation;
}

function supported(cwe: unknown): SupportedCwe | null {
  return typeof cwe === 'string' ? normaliseCwe(cwe) : null;
}

/**
 * Runs proofs for the findings worth spending one on, and attaches the proof id
 * to each that ran. Findings are attempted in the order given, which is the
 * scan's own order: worst severity first, so a cap spends its runs where a
 * reader looks first.
 *
 * Concurrent passes over the same finding objects are safe to *run* but
 * only the most recently invoked pass may attach: an attempt that finishes
 * after a newer pass over its finding was invoked is counted `superseded`
 * and attaches nothing. Callers must still await a pass before building or
 * snapshot-reading a document from its findings — the CLI does; the
 * generation guard protects live objects, not snapshots already taken.
 */
export async function proveScanFindings(findings: ProvableFinding[], options: ProveOptions): Promise<ProveOutcome> {
  const outcome: ProveOutcome = {
    candidates: 0,
    attempted: 0,
    proven: 0,
    notReproducible: 0,
    inconclusive: 0,
    skippedForCap: 0,
    unsupportedCwe: 0,
  };

  if (!options.provider) {
    outcome.reason = 'the graph is off, and a proof is only attempted for a finding whose value path the graph proved';
    return outcome;
  }
  if (options.limit <= 0) {
    outcome.reason = 'the proof limit is 0';
    return outcome;
  }

  // Mint a generation per finding at pass invocation (after the early
  // returns above — a no-op pass must not supersede anyone), so freshness is
  // pass invocation order even for findings later in the array or still in
  // probe latency when a newer pass is invoked.
  const passGenerations = new Map<ProvableFinding, number>();
  for (const finding of findings) {
    const generation = beginProofGeneration(finding);
    if (generation !== undefined) passGenerations.set(finding, generation);
  }

  for (const finding of findings) {
    if (typeof finding.file !== 'string' || typeof finding.line !== 'number') continue;
    const cwe = supported(finding.cwe);
    if (!cwe) {
      outcome.unsupportedCwe += 1;
      continue;
    }

    // Only a proven value path is worth a container: a call path alone leaves
    // reachability undetermined, and verification of it would prove nothing.
    let probe: Awaited<ReturnType<ReachabilityProvider['probe']>>;
    try {
      probe = await options.provider.probe({
        findingId: `${finding.tool ?? 'scan'}:${finding.file}:${finding.line}`,
        scanner: String(finding.tool ?? 'scan'),
        rule: finding.rule ?? null,
        file: finding.file,
        line: finding.line,
        title: finding.title ?? '',
      });
    } catch {
      // A probe that throws answered nothing, and no proof was attempted for
      // this finding, so fabricating an inconclusive proof record would
      // misstate the outcome counts. Treat it exactly like the non-analysed
      // probes below — a provider that errors did not run (the judge
      // protocol's reading) — and move on, instead of aborting the pass and
      // leaving every later sibling unattempted.
      continue;
    }
    if (probe.status !== 'analysed' || !probe.reachable || !probe.sinkConfirmed) continue;
    outcome.candidates += 1;

    if (outcome.attempted >= options.limit) {
      outcome.skippedForCap += 1;
      continue;
    }
    outcome.attempted += 1;

    const generation = passGenerations.get(finding) ?? beginProofGeneration(finding);

    const requestFinding = {
      file: finding.file,
      line: finding.line,
      cwe,
      scanner: String(finding.tool ?? 'scan'),
      rule: finding.rule ?? null,
      title: finding.title ?? '',
    };
    let record: ProofRecord;
    const startedAt = new Date().toISOString();
    try {
      record = await (options.verify ?? verifyFinding)({
        finding: requestFinding,
        projectRoot: options.target,
        timeoutMs: options.timeoutMs,
        reachabilityResult: probe,
      });
    } catch (error) {
      // The verifier is contracted never to throw for a finding it cannot
      // verify, but an executor behind the seam (or an unexpected throw in
      // the check-writing paths, which have a finally and no catch) must not
      // abort the whole pass. Mirror the benchmark path: record this finding
      // inconclusive and continue with its siblings. The record carries no
      // `execution` — nothing ran — matching the verifier's early
      // inconclusive records, and carries the reachability summary this pass
      // already holds, as the verifier's own inconclusive records do; it then
      // meets the same verdict gate below, so it attaches nothing and counts
      // as inconclusive, never as proven.
      record = {
        runId: randomUUID(),
        verdict: 'inconclusive',
        reason: `the verifier threw: ${error instanceof Error ? error.message : String(error)}`,
        mechanism: 'function_call',
        cwe,
        finding: requestFinding,
        reachability: {
          id: 'graph',
          version: 'provided',
          status: probe.status,
          reachable: probe.reachable,
          sinkConfirmed: probe.sinkConfirmed,
          analysisId: probe.analysisId,
        },
        startedAt,
        finishedAt: new Date().toISOString(),
      };
    }

    // R4 epoch guard (R4-EPOCH-GUARD-DESIGN-2026-12-11.md §4.2): check-then-attach is synchronous — never insert an await between them.
    // A superseded attempt lands in no verdict bucket and attaches nothing, whatever its verdict.
    if (!isCurrentProofGeneration(finding, generation)) {
      // A newer pass over this finding was invoked while this attempt ran.
      // Whatever this attempt concluded — proven, refuted, inconclusive,
      // or the synthesised record from a throw — it must not attach, and
      // must not count as proven/notReproducible/inconclusive in this
      // pass's outcome. It was attempted; it was superseded.
      outcome.superseded = (outcome.superseded ?? 0) + 1;
    } else if (record.verdict === 'proven') {
      outcome.proven += 1;
      finding.proof = { kind: 'executable_proof', ref: record.runId };
    } else if (record.verdict === 'not-reproducible') {
      outcome.notReproducible += 1;
    } else {
      outcome.inconclusive += 1;
    }
  }

  return outcome;
}

/** One line, in the same voice as the graph summary. */
export function proveLine(outcome: ProveOutcome): string {
  if (outcome.reason) return `Prove: not attempted (${outcome.reason}).`;
  if (outcome.candidates === 0) {
    const unsupported =
      outcome.unsupportedCwe > 0
        ? `; ${outcome.unsupportedCwe} finding(s) in a CWE with no proof template (${SUPPORTED_CWES.join(', ')})`
        : '';
    return `Prove: no finding had a value path the graph proved${unsupported}.`;
  }
  const parts = [
    `attempted ${outcome.attempted} of ${outcome.candidates} finding(s) with a proven value path`,
    `${outcome.proven} proven`,
    `${outcome.notReproducible} not reproducible`,
    `${outcome.inconclusive} inconclusive`,
  ];
  if ((outcome.superseded ?? 0) > 0) parts.push(`${outcome.superseded} superseded by a newer pass`);
  if (outcome.skippedForCap > 0) parts.push(`${outcome.skippedForCap} skipped for the cap`);
  if (outcome.unsupportedCwe > 0) parts.push(`${outcome.unsupportedCwe} in a CWE with no template`);
  return `Prove: ${parts.join(', ')}.`;
}
