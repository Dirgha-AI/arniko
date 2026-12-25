/**
 * The normaliser: internal findings in, one contract document out.
 *
 * Everything a consumer sees is built here, once, and validated before it is
 * returned. The surfaces in `project.ts`, `sarif.ts` and `present.ts` are
 * projections of this document and carry no shape of their own.
 *
 * Three properties are structural, not incidental:
 *
 * - **Deterministic.** Scanner entries are sorted by id and findings by
 *   severity, state, then identifying fields. Two runs over the same input
 *   serialise to the same bytes whatever order the scanners finished in.
 * - **Self-describing.** Every requested scanner appears, including the ones
 *   that did not run, with a finite skip reason and the scanner's own
 *   explanation.
 * - **No secrets.** The excerpt is redacted before it enters the document, and
 *   a matched secret value has no field to travel in.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { deriveCapabilities } from '../capabilities/status.js';
import { GRAPH_NOT_AVAILABLE, JudgementProtocol } from '../judge/protocol.js';
import { J0_ID, J0_PROMPT_HASH } from '../judge/j0.js';
import { resolveJudgement, type Resolution } from '../judge/resolver.js';
import type { JudgeInput } from '../judge/types.js';
import { clampReason, severityRank } from '../scanners/contract.js';
import { assignStableIds, stableFindingId } from '../triage/fingerprint.js';
import type { RuleProvenance as SourceProvenance, ScannerReport } from '../types/index.js';
import type { Finding } from '../orchestrator.js';
import {
  CONTRACT_SCHEMA_URI,
  CONTRACT_VERSION,
  FINDING_STATES,
  SEVERITIES,
  type AnalysisCoverage,
  type Citation,
  type ContractDocument,
  type ContractFinding,
  type FailureKind,
  type FindingFix,
  type FindingLocation,
  type FindingPath,
  type FindingState,
  type Binding,
  type BinderSummary,
  type JudgeSummary,
  type PolicyApplication,
  type PolicySummary,
  type Risk,
  type RuleProvenance,
  type RuleUsage,
  type ScannerEntry,
  type SeverityCounts,
  type SkipReason,
  type StateCounts,
} from './types.js';
import { assertContractDocument } from './validate.js';

/**
 * An internal finding plus the deterministic evidence the pipeline may have
 * for it. `proof` is executable proof and only ever set by something that ran
 * the exploit; `exclusion` names the policy rule that removed the finding from
 * scope.
 */
export interface ContractFindingInput extends Finding {
  proof?: Citation;
  exclusion?: Citation;
  /**
   * The reason the analysis that would have decided this finding did not run.
   *
   * A scanner that knows it could not check something — a dependency with no
   * advisory database for its ecosystem, a rule it did not have the data to
   * evaluate — has to say so, or its silence reads as a clean result. Setting
   * this makes the finding `unknown` with that reason as its evidence, and no
   * probe or model vote can raise it.
   */
  unanalysed?: Citation;
  /** Data-only fix suggestions. Rendered, never executed. */
  fixes?: FindingFix[] | null;
}

export interface ContractInput {
  scanId: string;
  status: ContractDocument['scan']['status'];
  target?: string | null;
  /**
   * What kind of thing `target` names: something on disk, or a container image
   * reference. A path is the default because every caller predating container
   * scans gave one; an image says the identifier is a reference that resolves
   * to a digest rather than a location this process can walk.
   */
  targetKind?: 'path' | 'image';
  /** The digest a container image reference resolved to, when one is known. */
  targetDigest?: string | null;
  findings: ContractFindingInput[];
  scanners: ScannerReport[];
  startedAt?: Date | null;
  completedAt?: Date | null;
  durationMs?: number | null;
  error?: string | null;
  /** The engine's version. Read from package.json when omitted. */
  engineVersion?: string;
  /** Scanner versions, when the adapter knows one. */
  scannerVersions?: Record<string, string | null | undefined>;
  /** Arniko's weighted severity, when the caller computed one. */
  risk?: Risk | null;
  /**
   * Call edges a binder proposed and the graph then walked. Normally read from
   * a bindings file written by a resolution pass; the document records them so a
   * route that depends on one is re-derivable.
   */
  bindings?: Binding[];
  /**
   * The policy rules that matched, as the rule engine reported them. Recorded
   * rather than counted at this layer: a suppressed finding is gone from
   * `findings`, and the rule that removed it is the only evidence it existed.
   */
  policy?: PolicyApplication[] | null;
  /**
   * What the code analysis did with the source files it saw. Null when no
   * analysis ran at all and no tree was walked; a caller with a target should
   * always supply one, because a coverage record that names only scanners says
   * nothing about the files nobody read.
   */
  analysis?: AnalysisCoverage | null;
  /**
   * The rule packs the run applied. Absent means they are read from the
   * scanner reports, which is where the adapter that ran them recorded them;
   * a scan where no scanner applies rules records an empty list rather than
   * omitting the question.
   */
  ruleSets?: RuleUsage | null;
  /** Validate before returning. On by default: an invalid document is a bug. */
  validate?: boolean;
}

/**
 * What the run's detection rested on, from an explicit input or the reports.
 *
 * Two scanners may apply the same pack, and one pack named twice is one pack
 * here: entries are merged by id and the first wins. The merge does not claim
 * that the engine ran the rules once — naming a source twice still doubles the
 * findings on a line, which is the caller's configuration and not this
 * document's arithmetic.
 */
function ruleUsage(input: ContractInput): RuleUsage {
  if (input.ruleSets) return input.ruleSets;
  const packs = new Map<string, RuleUsage['packs'][number]>();
  const excluded = new Map<string, string>();
  for (const report of input.scanners) {
    for (const pack of report.ruleSets?.packs ?? []) {
      const seen = packs.get(pack.id);
      if (!seen || pack.version !== null) packs.set(pack.id, pack);
    }
    for (const entry of report.ruleSets?.excluded ?? []) excluded.set(entry.id, entry.reason);
  }
  return {
    packs: [...packs.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    excluded: [...excluded.entries()].map(([id, reason]) => ({ id, reason: clampReason(reason) })),
  };
}

/**
 * Most actionable first. Ties fall through to the identifying fields. Exported
 * because a comparison between two runs needs the same order the document is
 * sorted in: "did this get worse" has to mean what "list it first" means.
 */
export const STATE_URGENCY: Record<FindingState, number> = {
  exploitable: 0,
  reachable: 1,
  present: 2,
  unknown: 3,
  unreachable: 4,
  not_applicable: 5,
};

const EXCERPT_LIMIT = 4096;

/**
 * Patterns for values that must never leave the process: cloud keys, forge
 * tokens, provider keys, and any long opaque token that could be a credential
 * this file has not heard of. Redaction is deliberately greedy: losing a hash
 * from an excerpt costs a reader nothing, leaking a live key costs everything.
 */
const SECRET_PATTERNS: readonly RegExp[] = [
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{32,}(?![A-Za-z0-9+/_=-])/g,
];

/** Replaces anything that looks like a credential and caps the length. */
export function redactExcerpt(text: string): string {
  let out = text;
  for (const pattern of SECRET_PATTERNS) out = out.replace(pattern, '[redacted]');
  return out.length > EXCERPT_LIMIT ? `${out.slice(0, EXCERPT_LIMIT - 1)}…` : out;
}

/**
 * The message a finding carries, bounded.
 *
 * A scanner writes prose and one of them exceeded the schema's 8 KiB cap, which
 * failed validation and discarded the whole document — every finding from a
 * scan lost to one long string. The producer clamps instead, with a marker that
 * says a reader is looking at the front of the text, and the text it dropped
 * goes into the evidence so nothing is actually lost while the field stays a
 * bound a consumer can rely on.
 */
export const MAX_MESSAGE = 8192;

const TRUNCATION_MARKER = ' … [truncated: the scanner wrote more than 8 KiB; the rest is in this finding\'s excerpt]';

export function clampMessage(text: string): { message: string; truncated: boolean } {
  if (text.length <= MAX_MESSAGE) return { message: text, truncated: false };
  return { message: `${text.slice(0, MAX_MESSAGE - TRUNCATION_MARKER.length)}${TRUNCATION_MARKER}`, truncated: true };
}

/** `excerpt`'s own bound, so the recovered text lands in a field that accepts it. */
const MAX_EXCERPT = 4096;

/**
 * The other bounds the schema sets on a string a scanner wrote.
 *
 * The message was the field that bit, and it is not the only one a scanner can
 * overrun: a rule id becomes the title, a remediation is prose. A single value
 * past its cap fails validation and takes every finding with it, so each is
 * bounded here, at the producer, where the truncation can be marked and counted.
 */
const CAPS = { title: 512, remediation: 8192, cwe: 128, owasp: 256, category: 128 } as const;

/** Prose: truncate and say so. An identifier too long to store is not reported at all. */
function boundText(value: string | null | undefined, cap: number, mark: boolean): string | null {
  if (value === null || value === undefined) return null;
  if (value.length <= cap) return value;
  if (!mark) return null;
  const marker = ' … [truncated]';
  return `${value.slice(0, cap - marker.length)}${marker}`;
}

function excerptOf(finding: Finding): string | null {
  const evidence = finding.evidence;
  if (typeof evidence !== 'string' || evidence.length === 0) return null;
  return redactExcerpt(evidence);
}

/**
 * The evidence a truncated message leaves behind.
 *
 * The scanner's own excerpt wins; only when it has none does the message's full
 * text take its place, still redacted and still bounded by the field it lands
 * in. A reader who needs the whole message has it, and a reader who needs the
 * source has what the scanner quoted.
 */
function evidenceForTruncation(finding: Finding, fullMessage: string): string | null {
  const existing = excerptOf(finding);
  if (existing !== null) return existing;
  return redactExcerpt(fullMessage.slice(0, MAX_EXCERPT));
}

function locationOf(finding: Finding): FindingLocation | null {
  if (!finding.file) return null;
  return {
    file: finding.file,
    line: typeof finding.line === 'number' ? finding.line : null,
    column: null,
  };
}

/**
 * The finding's rule provenance in the contract's shape.
 *
 * Copied field by field rather than spread: the contract type is what a
 * consumer validates against, so a field added to the internal record does not
 * reach the document until it is a documented contract field.
 */
/**
 * One source, in the contract's shape.
 *
 * Copied field by field rather than spread: the contract type is what a
 * consumer validates against, so a field added to the internal record does not
 * reach the document until it is a documented contract field.
 */
function provenanceOfRuleSource(source: SourceProvenance | undefined): RuleProvenance | null {
  if (!source) return null;
  return {
    id: source.id,
    origin: source.origin,
    licence: source.licence,
    redistributable: source.redistributable,
    commercialUse: source.commercialUse,
    ref: source.ref,
  };
}

function ruleSourceOf(finding: Finding): RuleProvenance | null {
  return provenanceOfRuleSource(finding.ruleSource);
}

/**
 * Every source that claimed the finding, in one sorted list.
 *
 * A scanner that names one source gets a list of one, so a consumer that reads
 * only this field still sees every claimant, and a scanner that uses no rules
 * gets null rather than an empty list. `ruleSource` is written from the first
 * entry rather than taken separately, so the two fields cannot disagree about
 * which pack is canonical.
 */
function ruleSourcesOf(finding: Finding): RuleProvenance[] | null {
  const named = (finding.ruleSources ?? [])
    .map((source) => provenanceOfRuleSource(source))
    .filter((source): source is RuleProvenance => source !== null)
    // The locator breaks a tie on the id: every operator rule directory records
    // the id `operator-supplied`, and two of them are two packs.
    .sort((a, b) => (a.id !== b.id ? (a.id < b.id ? -1 : 1) : a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
  if (named.length > 0) return named;
  const single = ruleSourceOf(finding);
  return single ? [single] : null;
}

function toJudgeInput(id: string, finding: ContractFindingInput): JudgeInput {
  return {
    findingId: id,
    scanner: String(finding.tool),
    rule: finding.ruleId ?? finding.rule ?? null,
    severity: finding.severity,
    title: finding.title,
    message: finding.message || finding.description || finding.title,
    location: locationOf(finding),
    excerpt: excerptOf(finding),
    proof: finding.proof ?? null,
    exclusion: finding.exclusion ?? null,
    unanalysed: finding.unanalysed ?? null,
  };
}

/**
 * The adapters explain themselves in prose; a consumer needs a vocabulary. The
 * contract keeps both: a finite reason a machine can branch on, and the
 * scanner's own words. Anything unrecognised is `unsupported_target` or
 * `internal`, which are honest defaults rather than a guess at specificity.
 */
export function skipReasonFor(reason: string | undefined): SkipReason {
  const text = (reason ?? '').toLowerCase();
  // A version outside the supported range is not a missing binary: the tool is
  // installed and answers, it is just a major nobody tested. Checked before the
  // missing pattern because the reason carries the range text.
  if (/version_unsupported|unsupported version|version .*(outside|unsupported|range|requires|below minimum|above maximum)/.test(text))
    return 'version_unsupported';
  // A bare `policy` matched "Policy check failed: fetch failed" from the NeMo
  // adapter and read a server that was down as a licensing decision.
  if (/disabled|excluded|not enabled|hosted|licen[cs]e/.test(text)) return 'policy_excluded';
  if (/not found|missing|absent|not installed|no such file|enoent/.test(text)) return 'binary_missing';
  // A service-backed adapter whose server is not answering was previously read
  // as `unsupported_target`, which told a consumer the target was wrong when
  // the endpoint was simply down or unconfigured.
  if (/unreachable|unavailable|refused|econnrefused|fetch failed|failed to connect|no connection/.test(text))
    return 'service_unavailable';
  return 'unsupported_target';
}

export function failureKindFor(reason: string | undefined): FailureKind {
  const text = (reason ?? '').toLowerCase();
  if (/version_unverified|version check (failed|timed out)|unparseable version|version output was not parseable/.test(text))
    return 'version_unverified';
  if (/timeout|timed out|deadline/.test(text)) return 'timeout';
  if (/parse|invalid json|unexpected token|schema/.test(text)) return 'parse_error';
  if (/exit|non-zero|nonzero|status [1-9]/.test(text)) return 'exit_nonzero';
  if (/crash|killed|signal|segfault/.test(text)) return 'crash';
  return 'internal';
}

/**
 * The document's finding order: most actionable first. Exported so a
 * transform that changes a state re-sorts with the same rule rather than a
 * second definition of "most actionable".
 */
export function compareFindings(a: ContractFinding, b: ContractFinding): number {
  const bySeverity = severityRank(b.severity) - severityRank(a.severity);
  if (bySeverity !== 0) return bySeverity;
  const byState = STATE_URGENCY[a.state] - STATE_URGENCY[b.state];
  if (byState !== 0) return byState;
  const keys: [string, string][] = [
    [a.scanner, b.scanner],
    [a.rule ?? '', b.rule ?? ''],
    [a.location?.file ?? '', b.location?.file ?? ''],
    [String(a.location?.line ?? 0).padStart(10, '0'), String(b.location?.line ?? 0).padStart(10, '0')],
    [a.title, b.title],
    [a.message, b.message],
    [a.id, b.id],
  ];
  for (const [left, right] of keys) {
    if (left !== right) return left < right ? -1 : 1;
  }
  return 0;
}

function attachState(
  base: Omit<ContractFinding, 'state' | 'stateSupport'>,
  state: FindingState,
  support: Citation,
  path: FindingPath | null,
): ContractFinding {
  switch (state) {
    case 'exploitable':
      return { ...base, state, stateSupport: { kind: 'executable_proof', ref: support.ref } };
    case 'reachable': {
      // The resolver only reaches this state from a completed analysis, which
      // always carries the path it found.
      if (!path) throw new Error(`contract: reachable finding ${base.id} has no recorded path`);
      return { ...base, state, path, stateSupport: { kind: 'graph_path', ref: support.ref } };
    }
    case 'present':
      // A finding the code analysis was never asked about says so; everything
      // else that is `present` stands on the scanner's word.
      return {
        ...base,
        state,
        stateSupport: {
          kind: support.kind === 'presence_without_location' ? 'presence_without_location' : 'scanner_output',
          ref: support.ref,
        },
      };
    case 'unreachable':
      return { ...base, state, path: null, stateSupport: { kind: 'graph_analysis', ref: support.ref } };
    case 'not_applicable':
      return { ...base, state, stateSupport: { kind: 'exclusion_rule', ref: support.ref } };
    case 'unknown':
      return { ...base, state, stateSupport: { kind: 'unanalysed', ref: support.ref } };
  }
}

function engineVersion(): string {
  try {
    const manifest = JSON.parse(
      readFileSync(fileURLToPath(new URL('../../package.json', import.meta.url)), 'utf8'),
    ) as { version?: string };
    return manifest.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function iso(value: Date | null | undefined): string | null {
  return value && !Number.isNaN(value.getTime()) ? value.toISOString() : null;
}

/** One internal finding, identified and ready to judge. */
interface Identified {
  finding: ContractFindingInput;
  id: string;
}

/**
 * The path a finding's file is relative to, when the target is one.
 *
 * An image reference is not a directory, and a target that is already relative
 * is not a root to strip. The id has to be the same for a checkout at any
 * absolute path, so when the target is absolute it is the root.
 */
function scanRoot(input: ContractInput): string | undefined {
  if (input.targetKind === 'image') return undefined;
  const target = input.target;
  if (typeof target !== 'string' || target.length === 0) return undefined;
  // Only an absolute target is a root to strip: a relative one is where the
  // caller stood, and the finding's path is already relative to that.
  const absolute = target.startsWith('/') || /^[A-Za-z]:[\\/]/.test(target);
  return absolute ? target : undefined;
}

/**
 * Assigns each finding its content-derived id, disambiguating exact duplicates.
 *
 * The id is a digest of what the finding is about (class, rule, normalised
 * location, content), not of how a tool phrased it, and a duplicate's suffix is
 * chosen by a digest of its differing content rather than its position. Two
 * runs over the same findings therefore produce the same ids whatever order
 * the scanners finished in, and a message that changed wording keeps its id.
 */
function identify(findings: ContractFindingInput[], root?: string): Identified[] {
  const ids = assignStableIds(findings, root ? { root } : {});
  return findings.map((finding, index) => ({ finding, id: ids[index] as string }));
}

/**
 * `fnd_` plus 16 hex characters for one finding.
 *
 * Kept for callers that named a finding one at a time; `assignStableIds` is the
 * authoritative form because disambiguating duplicates needs the whole list.
 */
export function findingId(finding: Finding, occurrence = 1): string {
  return stableFindingId(finding, {}, occurrence);
}

/**
 * Assembles the document from resolved judgements. Pure and synchronous, so the
 * sync and async entry points below cannot drift apart.
 */
/**
 * The policy block, or null when no rule matched.
 *
 * Sorted by rule id and recomputed from the applications rather than trusting a
 * caller's totals: a count that disagrees with its own rules is the sort of
 * number this contract exists to keep out.
 */
function policySummary(applied: PolicyApplication[] | null | undefined): PolicySummary | null {
  if (!applied || applied.length === 0) return null;
  const rules = [...applied]
    .sort((a, b) => (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0))
    .map(({ ruleId, action, matched }) => ({ ruleId, action, matched }));
  return {
    rules,
    suppressed: rules.filter((rule) => rule.action === 'suppress').reduce((total, rule) => total + rule.matched, 0),
    escalated: rules.filter((rule) => rule.action === 'escalate').reduce((total, rule) => total + rule.matched, 0),
  };
}

function assemble(
  input: ContractInput,
  identified: Identified[],
  resolutions: Resolution[],
  judges: JudgeSummary[],
  binders: BinderSummary[],
): ContractDocument {
  const findings = identified
    .map(({ finding, id }, index) => {
      const resolution = resolutions[index] as Resolution;
      const fullMessage = finding.message || finding.description || finding.title;
      const clamped = clampMessage(fullMessage);
      const messageTruncated = clamped.truncated;
      const ruleSources = ruleSourcesOf(finding);
      return attachState(
        {
          id,
          scanner: String(finding.tool),
          rule: finding.ruleId ?? finding.rule ?? null,
          severity: finding.severity,
          title: boundText(finding.title, CAPS.title, true) ?? 'untitled finding',
          message: clamped.message,
          location: locationOf(finding),
          path: resolution.path,
          excerpt: messageTruncated ? evidenceForTruncation(finding, fullMessage) : excerptOf(finding),
          remediation: boundText(finding.remediation, CAPS.remediation, true),
          cwe: boundText(finding.cwe, CAPS.cwe, false),
          owasp: boundText(finding.owasp, CAPS.owasp, false),
          category: boundText(finding.category, CAPS.category, false),
          // Derived from the list, so the single record and the plural one
          // cannot name different packs as canonical.
          ruleSource: ruleSources?.[0] ?? null,
          ruleSources,
          ...(finding.fixes && finding.fixes.length > 0 ? { fixes: finding.fixes } : {}),
          judgement: resolution.judgement,
          suppression: null,
        },
        resolution.judgement.verdict,
        resolution.support,
        resolution.path,
      );
    })
    .sort(compareFindings);

  const scanners: ScannerEntry[] = [...input.scanners]
    .sort((a, b) => (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0))
    .map((report) => {
      const skipped = report.status === 'skipped';
      return {
        id: report.tool,
        version: input.scannerVersions?.[report.tool] ?? null,
        status: report.status,
        skipReason: skipped ? skipReasonFor(report.reason) : null,
        // The adapter's own classification when it made one; the reason's
        // wording decides only for a failure nobody classified.
        failureKind:
          report.status === 'failed' ? (report.failureKind ?? failureKindFor(report.reason)) : null,
        reason: report.reason === undefined ? null : clampReason(report.reason),
        durationMs: skipped ? null : report.durationMs,
        findings: skipped ? 0 : findings.filter((finding) => finding.scanner === report.tool).length,
      };
    });

  const summary = Object.fromEntries(SEVERITIES.map((key) => [key, 0])) as SeverityCounts;
  summary.total = 0;
  const states = Object.fromEntries(FINDING_STATES.map((key) => [key, 0])) as StateCounts;
  for (const finding of findings) {
    summary[finding.severity] += 1;
    summary.total += 1;
    states[finding.state] += 1;
  }

  const skippedScanners = scanners.filter((scanner) => scanner.status === 'skipped').map((scanner) => scanner.id);
  const failedScanners = scanners.filter((scanner) => scanner.status === 'failed').map((scanner) => scanner.id);
  // Per-capability outcomes: what the scan proved by capability, not just how
  // many scanners completed. Producer always writes this block; the verdict
  // and exit code read it (see src/capabilities/verdict.ts).
  const capabilityCoverage = deriveCapabilities(scanners, findings);

  const document: ContractDocument = {
    $schema: CONTRACT_SCHEMA_URI,
    schema: CONTRACT_VERSION,
    engine: {
      name: 'arniko',
      version: input.engineVersion ?? engineVersion(),
      contract: CONTRACT_VERSION,
      judges,
      binders,
    },
    scan: {
      id: input.scanId,
      status: input.status,
      target: input.target
        ? { kind: input.targetKind ?? 'path', value: input.target, digest: input.targetDigest ?? null }
        : { kind: 'unknown', value: null, digest: null },
      startedAt: iso(input.startedAt),
      completedAt: iso(input.completedAt),
      durationMs: input.durationMs ?? null,
      error: input.error ?? null,
    },
    scanners,
    coverage: {
      requested: scanners.length,
      completed: scanners.filter((scanner) => scanner.status === 'completed').length,
      skipped: skippedScanners.length,
      failed: failedScanners.length,
      skippedScanners,
      failedScanners,
      // Findings with no file and line: reachability was never applicable to
      // them, which is not an analysis that came up empty.
      notLocated: findings.filter((finding) => finding.location === null || finding.location.line === null).length,
      analysis: input.analysis ?? null,
      capabilities: capabilityCoverage.capabilities,
      inScope: capabilityCoverage.inScope,
      complete: capabilityCoverage.complete,
      unverified: capabilityCoverage.unverified,
    },
    summary,
    states,
    suppressions: {
      total: 0,
      baseline: 0,
      inline: 0,
      vex: 0,
      sources: [],
      ignored: [],
    },
    // The document's risk object is the contract's three fields, projected rather
    // than passed through: the scan result also carries the decomposable
    // factors, the SLA class and the per-class counts, and the schema forbids
    // properties it has not declared. Those stay on `ScanResult.risk` for the
    // API and are formalised in the contract separately.
    risk: input.risk
      ? { score: input.risk.score, level: input.risk.level, counts: input.risk.counts }
      : null,
    policy: policySummary(input.policy),
    bindings: [...(input.bindings ?? [])].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    ruleSets: ruleUsage(input),
    findings,
  };

  if (input.validate !== false) assertContractDocument(document);
  return document;
}

/**
 * Turns one scan into the contract document, running the judge protocol.
 *
 * Judging happens before sorting so the state can take part in the order, and
 * every judge run is awaited so a slow model cannot reorder the output.
 */
export async function normaliseScan(
  input: ContractInput,
  protocol: JudgementProtocol = new JudgementProtocol(),
): Promise<ContractDocument> {
  const identified = identify(input.findings, scanRoot(input));
  const resolutions = await Promise.all(
    identified.map(({ finding, id }) => protocol.judge(toJudgeInput(id, finding))),
  );
  return assemble(input, identified, resolutions, protocol.summary(), protocol.binderSummary());
}

/**
 * The same document without a judge protocol: no reachability analysis ran, so
 * every finding is `present` with the reason recorded. Used by callers that
 * hold scanner results and nothing else, such as the in-memory SARIF exporter.
 */
export function buildContractDocument(input: ContractInput): ContractDocument {
  const identified = identify(input.findings, scanRoot(input));
  const resolutions = identified.map(({ finding, id }) =>
    resolveJudgement(
      toJudgeInput(id, finding),
      { status: 'unavailable', reason: GRAPH_NOT_AVAILABLE, attempted: false },
      [],
      { j0Version: '0' },
    ),
  );
  const judges: JudgeSummary[] = [
    { id: J0_ID, kind: 'deterministic', version: '0', promptHash: J0_PROMPT_HASH },
  ];
  return assemble(input, identified, resolutions, judges, []);
}
