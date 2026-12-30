/**
 * Decomposable finding risk and the scan-level aggregate.
 *
 * A finding is not worth a fixed number of points by severity: a medium finding
 * in code nothing can reach is not the same problem as a medium finding on an
 * internet-facing endpoint. Risk is the product of five factors —
 * base × reachability × exposure × exploitability × asset value — and the result
 * carries every factor with its provenance and evidence, so a reader can see why
 * a finding is P1 rather than P0. A bare number would be a failure: this module
 * never produces one.
 *
 * The scan score combines finding risks as a union,
 *
 *   score = 100 × (1 − Π(1 − rᵢ / 10))
 *
 * so it rises with both severity and count and never exceeds 100. It orders
 * scans against each other. It is not a CVSS equivalence, and the README says so.
 */

import { normaliseSeverity, severityRank } from '../scanners/contract.js';
import type { ScanSeverity } from '../types/index.js';
import {
  ASSET_VALUE_BANDS,
  BASE_BANDS,
  EXPLOITABILITY_BANDS,
  EXPOSURE_BANDS,
  REACHABILITY_BANDS,
  assumedFactor,
  clampBase,
  readRiskContext,
  resolveFactor,
  stateToReachability,
  type Factor,
  type FactorInput,
  type RiskContext,
  type RiskState,
} from './factors.js';
import { UNKNOWN_REACHABILITY, type ReachabilityProvider } from './reachability.js';
import { exposureFor, type DeploymentInventory } from './exposure.js';
import { classify, worstSla, type SlaClass } from './sla.js';
import type { FeedCatalog } from '../feeds/types.js';

/** Only the fields the model reads, so any finding-shaped record scores. */
export interface RiskInput {
  severity: ScanSeverity | string;
  tool?: string;
  title?: string;
  file?: string;
  line?: number;
  ruleId?: string;
  /** The scanner's own rule name, for a finding that carries no rule id. */
  rule?: string;
  cwe?: string;
  /** A CVSS v3 score the adapter parsed, when it parsed one. */
  cvss?: { v3Score?: number };
  metadata?: Record<string, unknown>;
  /** The finding's verdict, when a caller already recorded one. */
  state?: string;
  /** The exclusion rule that removed the finding, when one did. */
  exclusion?: unknown;
}

/** What scoring may consult beyond the finding itself. */
export interface ScoringOptions {
  /** Where reachability comes from. Defaults to the provider that knows nothing. */
  reachability?: ReachabilityProvider;
  /** Deployment descriptors found in the scan target. */
  deployment?: DeploymentInventory;
  /** Asset value the owner declared for the whole scan. */
  assetValue?: FactorInput;
  /**
   * The exploit feeds to score against. Absent means the scan did not consult
   * them, and the exploitability factor stays `assumed` — the same number it had
   * before there was a producer, and never a silent `none`.
   */
  feeds?: FeedCatalog;
}

export interface FindingRisk {
  /** base × the four context factors, on a 0..10 scale. */
  score: number;
  /** 0..10: CVSS when measured, else the severity band. */
  base: Factor;
  reachability: Factor;
  exposure: Factor;
  exploitability: Factor;
  assetValue: Factor;
  /** Triage and remediation class this finding falls into. */
  sla: SlaClass;
  /** At least one factor is assumed, so the score is a floor. */
  uncertain: boolean;
}

export interface RiskScore {
  /** Aggregate 0..100. */
  score: number;
  /** Worst severity present, or `none` when the scan is clean. */
  level: ScanSeverity | 'none';
  /** Findings counted per severity, every level present. */
  counts: Record<ScanSeverity, number>;
  /** Worst SLA class any finding falls into; `none` for a clean scan. */
  sla: SlaClass | 'none';
  /** Findings counted per SLA class, every class present. */
  bySla: Record<SlaClass, number>;
}

/** Scores one finding into its factors, class and provenance. */
export function findingRisk(finding: RiskInput, options: ScoringOptions = {}): FindingRisk {
  const context = readRiskContext(finding.metadata);

  const base = resolveBase(finding, context);
  const resolvedReachability = resolveReachability(finding, context, options);
  const reachability = resolvedReachability.factor;
  // A provider that knows a finding is not applicable excludes it just as a
  // declared state does: the verdict carries the state, not only a number. A
  // declared `unknown` is an admission that nothing is known, so the provider's
  // answer still counts.
  // A finding an exclusion rule removed is not risk, whatever its severity:
  // the exclusion is the verdict, and the score must not count it.
  const excluded = finding.exclusion !== undefined || finding.state === 'not_applicable';
  const state: RiskState = excluded
    ? 'not_applicable'
    : context.state && context.state !== 'unknown'
      ? context.state
      : resolvedReachability.state;
  const exposure = resolveExposure(finding, context, options);
  // An exploitability band that was declared, or that the metadata measured, or
  // nothing — and the factor's evidence says which of those happened in every case.
  // A factor that falls to the assumed default without saying so is how a package
  // nobody checked reads as a package nobody exploits.
  const declaredExploitability = context.exploitability ?? measuredExploitability(finding.metadata);
  const exploitability = withEvidence(
    resolveFactor(declaredExploitability, EXPLOITABILITY_BANDS),
    context.evidence?.exploitability ??
      exploitabilityEvidence(finding.metadata, typeof declaredExploitability === 'string' ? declaredExploitability : undefined)
  );
  const assetValue = withEvidence(
    resolveFactor(context.assetValue ?? options.assetValue, ASSET_VALUE_BANDS),
    context.evidence?.assetValue
  );

  const sla = classify(base.value, reachability.value, exposure.value, assetValue.value, state);
  // An excluded finding is not risk and scores 0. Every other finding keeps a
  // visible floor: rounding a tiny product to 0.00 would tell a reader "no risk"
  // about a finding that was reported.
  const score =
    sla === 'excluded'
      ? 0
      : Math.max(
          0.01,
          round2(base.value * reachability.value * exposure.value * exploitability.value * assetValue.value)
        );

  return {
    score,
    base,
    reachability,
    exposure,
    exploitability,
    assetValue,
    sla,
    uncertain: [reachability, exposure, exploitability, assetValue].some((factor) => factor.provenance === 'assumed'),
  };
}

/**
 * Scores a set of findings.
 *
 * The aggregate is the union of the finding risks, so twenty criticals outrank
 * one and a clean scan is a clean zero. Excluded findings are counted by class
 * and left out of the score: they are not risk.
 */
export function scoreScan(findings: RiskInput[], options: ScoringOptions = {}): RiskScore {
  const counts: Record<ScanSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const bySla: Record<SlaClass, number> = {
    P0: 0,
    P1: 0,
    P2: 0,
    P3: 0,
    P4: 0,
    excluded: 0,
  };

  let unaffected = 1;
  let level: ScanSeverity | 'none' = 'none';
  let sla: SlaClass | 'none' = 'none';

  for (const finding of findings) {
    const severity = normaliseSeverity(finding.severity);
    counts[severity] += 1;
    if (level === 'none' || severityRank(severity) > severityRank(level)) {
      level = severity;
    }

    const risk = findingRisk(finding, options);
    bySla[risk.sla] += 1;
    if (risk.sla === 'excluded') continue;
    sla = worstSla(sla, risk.sla);
    unaffected *= 1 - Math.min(1, risk.score / 10);
  }

  return {
    score: Math.round(100 * (1 - unaffected)),
    level,
    counts,
    sla,
    bySla,
  };
}

/**
 * Orders findings most-dangerous first, by their decomposed risk rather than
 * their severity, so a reachable medium outranks a medium in dead code.
 *
 * Ties break on severity, then tool, file, line and title, so the same finding
 * set always comes back in the same order — a diff between two scans means
 * something only if the order is stable.
 */
export function rankFindings<T extends RiskInput>(findings: T[], options: ScoringOptions = {}): T[] {
  const risks = new Map<T, FindingRisk>();
  for (const finding of findings) risks.set(finding, findingRisk(finding, options));

  return [...findings].sort((a, b) => {
    const riskA = risks.get(a)!;
    const riskB = risks.get(b)!;
    if (riskA.score !== riskB.score) return riskB.score - riskA.score;
    const bySeverity = severityRank(normaliseSeverity(b.severity)) - severityRank(normaliseSeverity(a.severity));
    if (bySeverity !== 0) return bySeverity;
    return (
      compare(a.tool, b.tool) ||
      compare(a.file, b.file) ||
      (a.line ?? 0) - (b.line ?? 0) ||
      compare(a.title, b.title)
    );
  });
}

/** Trend of a score against the previous scan's score. */
export function trendSince(
  previous: number | null,
  current: number
): 'improving' | 'stable' | 'worsening' {
  if (previous === null) return 'stable';
  const difference = current - previous;
  if (difference < -5) return 'improving';
  if (difference > 5) return 'worsening';
  return 'stable';
}

function resolveBase(finding: RiskInput, context: RiskContext): Factor {
  if (context.base !== undefined) {
    if (typeof context.base === 'string') {
      const band = context.base.trim().toLowerCase();
      if (Object.hasOwn(BASE_BANDS, band)) {
        return withEvidence(
          { value: BASE_BANDS[band as ScanSeverity], provenance: 'configured', source: 'operator' },
          context.evidence?.base
        );
      }
    } else if (typeof context.base === 'number') {
      return withEvidence({ value: clampBase(context.base), provenance: 'configured', source: 'operator' }, context.evidence?.base);
    } else if (context.base && typeof context.base.value === 'number') {
      return {
        value: clampBase(context.base.value),
        provenance: 'measured',
        source: context.base.source ?? 'operator',
        ...(context.base.evidence ?? context.evidence?.base
          ? { evidence: context.base.evidence ?? context.evidence?.base }
          : {}),
      };
    }
  }

  const measured = measuredBase(finding);
  if (measured !== undefined) {
    return {
      value: clampBase(measured),
      provenance: 'measured',
      source: 'cvss',
      evidence: 'CVSS score reported by the adapter',
    };
  }

  // The adapter scored nothing, but the feeds may have: NVD carries the CNA's own
  // CVSS, and since April 2026 it is the only place several CVEs are scored at
  // all. This is still a measurement, and it names NVD rather than the adapter.
  const fromNvd = nvdBase(finding.metadata);
  if (fromNvd !== undefined) {
    return {
      value: clampBase(fromNvd.score),
      provenance: 'measured',
      source: 'nvd',
      evidence: `CVSS ${fromNvd.score.toFixed(1)} from NVD ${fromNvd.readAt} (${fromNvd.cve}${
        fromNvd.vector ? `, ${fromNvd.version}` : ''
      })`,
    };
  }

  const severity = normaliseSeverity(finding.severity);
  return {
    value: BASE_BANDS[severity],
    provenance: 'measured',
    source: 'adapter-severity',
    evidence: `the adapter reported ${severity}`,
  };
}

function resolveReachability(
  finding: RiskInput,
  context: RiskContext,
  options: ScoringOptions
): { factor: Factor; state: RiskState } {
  const declared = context.state ?? 'unknown';

  if (context.reachability !== undefined) {
    return {
      factor: withEvidence(resolveFactor(context.reachability, REACHABILITY_BANDS), context.evidence?.reachability),
      state: declared,
    };
  }

  const declaredBand = stateToReachability(declared);
  if (declaredBand) {
    return {
      factor: withEvidence(
        { ...REACHABILITY_BANDS[declaredBand]! },
        context.evidence?.reachability ?? `finding state declared as ${declared}`
      ),
      state: declared,
    };
  }

  const provider = options.reachability ?? UNKNOWN_REACHABILITY;
  const verdict = provider.resolve({
    tool: finding.tool ?? 'unknown',
    title: finding.title ?? '',
    file: finding.file,
    line: finding.line,
    ruleId: finding.ruleId,
    rule: finding.rule,
    cwe: finding.cwe,
  });

  const band =
    typeof verdict.state === 'string' && Object.hasOwn(REACHABILITY_BANDS, verdict.state)
      ? (REACHABILITY_BANDS[verdict.state] ?? REACHABILITY_BANDS['unknown']!)
      : REACHABILITY_BANDS['unknown']!;
  return {
    factor: {
      ...band,
      evidence: verdict.evidence ?? `reachability provider "${provider.name}" reported ${verdict.state}`,
    },
    state: verdict.state,
  };
}

function resolveExposure(finding: RiskInput, context: RiskContext, options: ScoringOptions): Factor {
  if (context.exposure !== undefined) {
    return withEvidence(resolveFactor(context.exposure, EXPOSURE_BANDS), context.evidence?.exposure);
  }

  const service =
    context.service ??
    (typeof finding.metadata?.['service'] === 'string' ? (finding.metadata['service'] as string) : undefined);
  const deployed = exposureFor(options.deployment, service);
  if (deployed) {
    return { ...EXPOSURE_BANDS[deployed.band]!, evidence: deployed.evidence };
  }

  return assumedFactor();
}

/** A CVSS score an adapter measured, wherever the adapter left it. */
function measuredBase(finding: RiskInput): number | undefined {
  const candidates = [
    finding.cvss?.v3Score,
    finding.metadata?.['cvssScore'],
    finding.metadata?.['cvss'],
  ];
  for (const candidate of candidates) {
    if (typeof candidate === 'number' && Number.isFinite(candidate)) return candidate;
  }
  return undefined;
}

/** Exploitability an adapter already knows from a feed it consulted. */
function measuredExploitability(metadata: Record<string, unknown> | undefined): string | undefined {
  if (!metadata) return undefined;
  // The feed producer's conclusion, when it reached one. It is written by
  // `src/feeds` and is the only path that can say `none`: silence from a feed
  // that was read is a measurement, and it must not fall to the assumed default.
  const band = metadata['exploitBand'];
  if (band === 'kev' || band === 'epss' || band === 'none') return band;
  if (metadata['kev'] === true) return 'kev';
  const epss = metadata['epss'];
  if (typeof epss === 'number' && Number.isFinite(epss) && epss >= 0.1) return 'epss';
  if (metadata['exploitPublic'] === true) return 'public';
  return undefined;
}

/**
 * What the exploitability factor read, including the reason when nothing was read.
 *
 * An `unknown` band carries the sentence the feeds produced — which snapshot was
 * missing, unreadable or stale — so a reader can tell "not known to be exploited"
 * from "we could not check". That distinction is the whole point of the producer.
 *
 * The remaining cases are here so that no path into this factor is silent. A band an
 * adapter asserted in its own metadata says so; a finding no feed could answer for
 * says that instead of leaving an empty field, which a reader would take for
 * "nothing to report".
 */
function exploitabilityEvidence(
  metadata: Record<string, unknown> | undefined,
  band: string | undefined
): string | undefined {
  const evidence = metadata?.['exploitEvidence'];
  if (typeof evidence === 'string' && evidence.length > 0) return evidence;
  if (band === undefined) {
    return 'no exploit feed answered for this finding: the factor is the assumed default, which is not a finding that exploitation is unlikely';
  }
  if (band === 'kev' || band === 'epss' || band === 'public') {
    return `an adapter asserted ${band} in the finding's metadata; no feed snapshot was consulted`;
  }
  return undefined;
}

/** The CVSS score the feeds carry for this finding's CVE, when the adapter scored none. */
function nvdBase(metadata: Record<string, unknown> | undefined): { score: number; cve: string; version: string; vector: string | null; readAt: string } | undefined {
  if (!metadata) return undefined;
  const score = metadata['nvdCvss'];
  if (typeof score !== 'number' || !Number.isFinite(score)) return undefined;
  const cve = typeof metadata['exploitCve'] === 'string' ? metadata['exploitCve'] : 'unknown CVE';
  const readAt = typeof metadata['nvdReadAt'] === 'string' ? metadata['nvdReadAt'].slice(0, 10) : 'latest snapshot';
  const version = typeof metadata['nvdCvssVersion'] === 'string' ? metadata['nvdCvssVersion'] : '';
  const vector = typeof metadata['nvdCvssVector'] === 'string' ? metadata['nvdCvssVector'] : null;
  return { score, cve, version, vector, readAt };
}

function withEvidence(factor: Factor, evidence: string | undefined): Factor {
  return evidence ? { ...factor, evidence } : factor;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function compare(a: string | undefined, b: string | undefined): number {
  return String(a ?? '').localeCompare(String(b ?? ''));
}
