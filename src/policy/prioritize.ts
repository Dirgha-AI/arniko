/**
 * Prioritization: the order a person should work in, with the reasons.
 *
 * This is the risk model (`src/scoring/risk.ts`) applied to contract findings.
 * It is not a second scoring model: the same five factors, the same bands, the
 * same provenance vocabulary, and the same exploit-feed join the scan uses.
 * What this module adds is the join for a document that carries no
 * `metadata` object: the CVE is read from the rule and the title, and the
 * exploit feeds are consulted with `exploitationFor` exactly as a scan does.
 *
 * Reachability comes from the finding's state, which is the contract's own
 * word for how far the analysis got: `exploitable` carries a proof,
 * `reachable` a recorded path, `present` only a scanner, `unreachable` a
 * completed analysis that found no path, `unknown` the absence of one. A
 * suppressed finding keeps its state and is marked `suppressed`; the gate
 * ignores it, and the priority list does not pretend it was never found.
 *
 * Order is total: score, then the contract's finding order (severity, state,
 * scanner, rule, file, line, title, message, id). The same set of findings
 * always comes back in the same order, so a diff between two runs means
 * something.
 */

import { compareFindings } from '../contract/normalise.js';
import type { ContractFinding, Severity } from '../contract/types.js';
import { cveOf, emptyCatalog, exploitationFor } from '../feeds/catalog.js';
import type { ExploitationBand, FeedCatalog } from '../feeds/types.js';
import type { Factor, FactorName, FactorSource, Provenance } from '../scoring/factors.js';
import { findingRisk, type RiskInput } from '../scoring/risk.js';
import type { SlaClass } from '../scoring/sla.js';

/** One factor of a priority score, with where its number came from. */
export interface PriorityFactor {
  name: FactorName;
  value: number;
  provenance: Provenance;
  source: FactorSource;
  /** Never empty: an assumed factor says so, a measured one names its producer. */
  evidence: string;
}

/** One finding, scored and explained. */
export interface PrioritizedFinding {
  id: string;
  scanner: string;
  rule: string | null;
  title: string;
  severity: Severity;
  state: ContractFinding['state'];
  file: string | null;
  line: number | null;
  cve: string | null;
  exploitation: { band: ExploitationBand; evidence: string };
  /** 0..10, the five-factor product. 0 when the finding is excluded. */
  score: number;
  sla: SlaClass;
  /** At least one factor is assumed, so the score is a floor, not a measurement. */
  uncertain: boolean;
  suppressed: boolean;
  /** Fixed order: base, reachability, exposure, exploitability, asset value. */
  factors: PriorityFactor[];
}

const FACTOR_ORDER: FactorName[] = ['base', 'reachability', 'exposure', 'exploitability', 'assetValue'];

function explain(name: FactorName, factor: Factor): PriorityFactor {
  const assumed = `no measurement: the assumed default ${factor.value} is used, which is neither safety nor certainty`;
  const evidence =
    factor.provenance === 'assumed'
      ? factor.evidence
        ? `${factor.evidence}; ${assumed}`
        : assumed
      : (factor.evidence ?? `${factor.source} produced ${factor.value}`);
  return { name, value: factor.value, provenance: factor.provenance, source: factor.source, evidence };
}

/** The risk input for a contract finding, with the feed join applied. */
function riskInput(finding: ContractFinding, catalog: FeedCatalog): { input: RiskInput; exploitation: { band: ExploitationBand; evidence: string }; cve: string | null } {
  const cve = cveOfFinding(finding);
  const signal = exploitationFor(catalog, cve);
  const input: RiskInput = {
    severity: finding.severity,
    tool: finding.scanner,
    title: finding.title,
    ...(finding.location ? { file: finding.location.file, line: finding.location.line ?? undefined } : {}),
    ...(finding.rule ? { ruleId: finding.rule } : {}),
    ...(finding.cwe ? { cwe: finding.cwe } : {}),
    metadata: {
      risk: { state: finding.state },
      exploitBand: signal.band,
      exploitEvidence: signal.evidence,
      ...(signal.kevCatalogRead ? { kev: signal.kev !== null } : {}),
      ...(signal.epssCatalogRead && signal.epss ? { epss: signal.epss.probability } : {}),
      ...(signal.nvd?.cvss ? { nvdCvss: signal.nvd.cvss.score } : {}),
    },
  };
  return { input, exploitation: { band: signal.band, evidence: signal.evidence }, cve };
}

function cveOfFinding(finding: ContractFinding): string | null {
  // The same reader the feed layer uses first: a rule or a title that *is* a
  // CVE. A contract finding has no metadata, so the rule is where a container
  // or dependency adapter puts the identifier.
  const exact = cveOf({
    title: finding.title,
    ...(finding.rule ? { rule: finding.rule } : {}),
  });
  if (exact) return exact;
  // Contract findings carry no vulnerabilityId field, and a scanner's title is
  // its own subject line (`Log4j RCE (CVE-2021-44228)`), so one token in the
  // title is read as the subject. The message is deliberately not searched: a
  // CVE quoted in prose is a citation, not the finding.
  const token = /\bCVE-\d{4}-\d{4,}\b/i.exec(finding.title);
  return token ? token[0].toUpperCase() : null;
}

/**
 * Scores every finding and returns them most urgent first.
 *
 * A catalog is optional. Without one the exploitability factor is `unknown`
 * with a reason, never `none`: a document scored on a machine that read no
 * feeds must not claim nothing is exploited.
 */
export function prioritizeFindings(findings: readonly ContractFinding[], catalog: FeedCatalog | null = null): PrioritizedFinding[] {
  const resolved = catalog ?? emptyCatalog('(none)', 'no feed snapshot was read, so exploitability is unknown');
  const scored = findings.map((finding) => {
    const { input, exploitation, cve } = riskInput(finding, resolved);
    const risk = findingRisk(input);
    const factors: Record<FactorName, Factor> = {
      base: risk.base,
      reachability: risk.reachability,
      exposure: risk.exposure,
      exploitability: risk.exploitability,
      assetValue: risk.assetValue,
    };
    return {
      finding,
      result: {
        id: finding.id,
        scanner: finding.scanner,
        rule: finding.rule,
        title: finding.title,
        severity: finding.severity,
        state: finding.state,
        file: finding.location?.file ?? null,
        line: finding.location?.line ?? null,
        cve,
        exploitation,
        score: risk.score,
        sla: risk.sla,
        uncertain: risk.uncertain,
        suppressed: finding.suppression !== null,
        factors: FACTOR_ORDER.map((name) => explain(name, factors[name])),
      } satisfies PrioritizedFinding,
    };
  });

  scored.sort((a, b) => {
    if (a.result.score !== b.result.score) return b.result.score - a.result.score;
    return compareFindings(a.finding, b.finding);
  });
  return scored.map((entry) => entry.result);
}
