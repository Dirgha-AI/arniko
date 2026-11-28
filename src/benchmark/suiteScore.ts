/**
 * Scoring an external suite: two metric families, and two axes inside ours.
 *
 * The first family is the suite's own arithmetic, so the number is comparable
 * to the ones other tools publish: for OWASP that is `TPR`, `FPR`, precision
 * and `Score = TPR - FPR` over test cases.
 *
 * The second family is ours, and it is deliberately **two axes, not one**:
 *
 * - **Detection** — was the weakness seen at all. A case is caught or missed,
 *   and nothing else decides it.
 * - **Claim accuracy** — given that something was seen, was the state attached
 *   to it right, and was the evidence for it real. `present` and an `unknown`
 *   with a reason are honest descriptions of method: they make no claim the
 *   suite's labels can refute, so they are counted as *unclaimed*, never as a
 *   wrong claim and never as a detection failure. A product that says "I saw
 *   this, I have not established that it is reachable" is answering correctly
 *   in a different register, and a harness that folded that into one right/wrong
 *   number would punish it for describing its own method accurately.
 *
 * Claims are only counted where a label can check them: `reachable` and
 * `exploitable` on a place the suite labels safe are over-claims, and
 * `unreachable` or `not_applicable` on a place it labels vulnerable is a false
 * denial. Both are real errors and both are in the same denominator.
 *
 * One more column exists because a corpus run showed it was missing: a true
 * positive and a false positive can carry the *same* state label in the *same*
 * file. A reviewer cannot tell them apart without redoing the analysis, which is
 * the one thing an evidence system exists to prevent, so it is counted and
 * printed rather than left as an anecdote.
 *
 * The four outcomes are the other half of the design. A case is `caught`,
 * `missed`, `excluded` or `unscored`, and the set arithmetic
 * `caught + missed + excluded + unscored == labelled` is checked rather than
 * assumed: a case that nobody loaded is missing from both the numerator and the
 * denominator, which is how a benchmark lies by omission. A case whose file was
 * never read is **excluded**, never `missed` — a scanner that did not run is not
 * a scanner that found nothing.
 */

import type { SuiteCase } from './suite.js';

/** The four outcomes, and there are only four. */
export type CaseOutcome = 'caught' | 'missed' | 'excluded' | 'unscored';

export interface SuiteFinding {
  scanner: string;
  rule: string | null;
  cwe: string | null;
  /** Every CWE the rule declares, when the run could read them from its pack. */
  cwes?: string[] | null;
  /** Relative to the suite root. */
  file: string | null;
  line: number | null;
  state: string;
}

export interface SuiteCaseResult {
  case: string;
  category: string;
  cwe: string | null;
  positive: boolean;
  outcome: CaseOutcome;
  /** Findings that matched this case's label. */
  hits: number;
  /** The strongest state among the hits, or null when nothing matched. */
  state: string | null;
  /** One matching finding, so a caught case is evidence rather than a count. */
  first: { file: string; line: number | null; rule: string | null; state: string } | null;
  /** Why the case was not scored, for `excluded`, and what ran instead for a miss. */
  why: string | null;
}

export interface StandardMetrics {
  tp: number;
  fn: number;
  tn: number;
  fp: number;
  /** Findings in code the suite does not label; excluded from precision. */
  unlabelled: number;
  tpr: number | null;
  fpr: number | null;
  precision: number | null;
  /** `TPR - FPR`, OWASP's own score, printed as a 0..100 number. */
  score: number | null;
}

export interface EvidenceStats {
  findings: number;
  byState: Record<string, number>;
  /** Findings carrying any evidence at all (`state != unknown`). */
  stateReached: number;
  stateReachedRate: number | null;
  /** Caught positive cases whose detection carried a path or a proof. */
  evidenceCases: number;
  evidenceCaseRate: number | null;
  proofAttempted: number;
  proofProven: number;
  proofRefuted: number;
  proofInconclusive: number;
  proofRate: number | null;
  /** Labelled positives we said nothing about at all. */
  abstained: number;
}

/**
 * The second axis: of the claims the labels can check, how many were right.
 *
 * `present` and `unknown` are absent from every count here on purpose. They are
 * the product saying what it did and did not establish, and scoring them as
 * either right or wrong would make honesty expensive.
 */
export interface ClaimStats {
  /** Findings whose state asserts something a label can check. */
  asserted: number;
  /** Claims the labels agree with. */
  confirmed: number;
  /** Claims the labels contradict. */
  refuted: number;
  accuracy: number | null;
  /** `reachable`/`exploitable` on a place the suite labels safe. */
  overclaim: number;
  /** False-positive findings on labelled places: `overclaimRate`'s denominator. */
  falsePositiveFindings: number;
  overclaimRate: number | null;
  /** `unreachable`/`not_applicable` on a place the suite labels vulnerable. */
  falseDenial: number;
  /** Findings that assert nothing a label can check: `present`, `unknown`. */
  unclaimed: number;
}

/**
 * Findings a reviewer cannot tell apart.
 *
 * A `(file, state)` pair holding both a finding that matches the suite's label
 * and one that does not: the same word on the same file, one right and one
 * wrong. The count is the cost of an evidence system that does not discriminate
 * in the output a person reads.
 */
export interface AmbiguousStates {
  /** `(file, state)` pairs with both a true and a false finding. */
  pairs: number;
  findings: number;
  /** Files that hold at least one of those pairs. */
  files: number;
  examples: Array<{ file: string; state: string; trueRules: string[]; falseRules: string[] }>;
}

export interface ProofCounts {
  attempted: number;
  proven: number;
  refuted: number;
  inconclusive: number;
}

export interface CategoryScore extends StandardMetrics {
  category: string;
  cases: number;
  positives: number;
}

export interface SuiteScoring {
  outcomes: SuiteCaseResult[];
  completeness: { labelled: number; scored: number; caught: number; missed: number; excluded: number; unscored: number };
  standard: StandardMetrics;
  /** The same run scored by file only, which is the other published convention. */
  standardByFile: StandardMetrics;
  evidence: EvidenceStats;
  claims: ClaimStats;
  ambiguous: AmbiguousStates;
  perCategory: CategoryScore[];
  falseNegatives: Array<{ case: string; category: string; why: string }>;
  exclusions: Array<{ case: string; reason: string; detail: string }>;
  unlabelled: Array<{ file: string; line: number | null; rule: string | null; cwe: string | null; state: string }>;
}

export interface SuiteScoringInput {
  cases: SuiteCase[];
  findings: SuiteFinding[];
  /** Files the scanner read. A case whose file is absent here was never analysed. */
  scannedFiles: Set<string>;
  /** Scanners that did not complete, with the cause the contract vocabulary gives. */
  stopped: Array<{ scanner: string; status: string; reason: string | null }>;
  /** True when every scanner the suite needed produced a report. */
  complete: boolean;
  /** Cases a sample left out. */
  unscored?: Set<string>;
  /** Extensions this run had a grammar for, for the `unsupported_language` reason. */
  analysedExtensions?: string[];
  /** Verification results, when `--verify` ran. Absent means "not measured". */
  proof?: ProofCounts;
  /**
   * How a finding's CWE is compared to a label. Defaults to `first`, which is
   * what the shipped result documents before this field existed.
   */
  cweTagMode?: 'first' | 'any';
}

/** How strong a claim a state is. Mirrors the contract's vocabulary. */
const STATE_RANK: Record<string, number> = {
  exploitable: 5,
  reachable: 4,
  present: 3,
  unreachable: 2,
  not_applicable: 1,
  unknown: 0,
};

/** The states that mean "Arniko attached evidence", which is the point of ours. */
const EVIDENCED = new Set(['exploitable', 'reachable']);

/** The states that assert something a suite's labels can check, in either direction. */
const ASSERTING = new Set(['exploitable', 'reachable', 'unreachable', 'not_applicable']);

function ratio(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

/** CWE ids as numbers, so `CWE-89` and `89` compare equal. */
export function cweNumber(cwe: unknown): string | null {
  const raw = Array.isArray(cwe) ? cwe[0] : cwe;
  if (typeof raw !== 'string') return null;
  const match = /(\d+)/.exec(raw);
  return match?.[1] ?? null;
}

/** Distance from a labelled line a detection may land and still be that case. */
export const LINE_WINDOW = 2;

/**
 * How a finding's CWE is compared to a case's label.
 *
 * `false` ignores the CWE and scores by file, the convention most published
 * OWASP readers use. `first` compares the one tag the scanner reported, which is
 * OWASP's own `SarifReader` behaviour. `any` compares every CWE the rule
 * declares: a rule that names both CWE-327 and CWE-328 has detected a case
 * labelled with either, and counting that as a miss measures which identifier a
 * rule listed first rather than whether it found anything.
 *
 * `true` is `first`, kept so a caller written before the modes existed does not
 * have to change to say the same thing.
 */
export type CweMatch = false | true | 'first' | 'any';

/**
 * Whether a finding lands on a case's label.
 *
 * `cwe: false` scores by file alone, which is what most published OWASP readers
 * do and what the older per-tool readers in `BenchmarkUtils` assume. It is
 * printed beside the CWE-matched number rather than instead of it, because the
 * two disagree by a factor of two on the same tool and a reader deserves to see
 * which convention a number came from.
 */
export function matchesCase(
  entry: SuiteCase,
  finding: { file: string | null; line: number | null; cwe: string | null; cwes?: string[] | null },
  mode: { cwe: CweMatch },
): boolean {
  if (finding.file === null) return false;
  if (!entry.where.files.includes(finding.file)) return false;
  if (mode.cwe !== false) {
    const wanted = new Set(entry.where.cwes.map((cwe) => cweNumber(cwe)));
    const reported =
      mode.cwe === 'any' && finding.cwes && finding.cwes.length > 0
        ? finding.cwes.map((cwe) => cweNumber(cwe)).filter((cwe): cwe is string => cwe !== null)
        : [cweNumber(finding.cwe)].filter((cwe): cwe is string => cwe !== null);
    if (reported.length === 0 || !reported.some((cwe) => wanted.has(cwe))) return false;
  }
  const lines = entry.where.lines?.[finding.file];
  if (!lines || lines.length === 0) return true;
  if (finding.line === null) return false;
  return lines.some((line) => Math.abs(line - finding.line!) <= LINE_WINDOW);
}

/** The reason a case could not be scored, in a vocabulary a reader can act on. */
function exclusionFor(
  entry: SuiteCase,
  input: SuiteScoringInput,
): { reason: string; detail: string } | null {
  const file = entry.where.files[0] ?? '';
  // A scanner that did not complete read nothing, whatever files exist with a
  // supported extension. Counting those cases as missed (or, worse, as true
  // negatives) is the failure this harness exists to prevent, so the whole run
  // is excluded instead.
  if (input.complete === false) {
    const first = input.stopped[0];
    return {
      reason: 'scanner_not_run',
      detail: first ? `${first.scanner} ${first.status}${first.reason ? ` (${first.reason})` : ''}` : 'no scanner completed',
    };
  }
  if (!input.scannedFiles.has(file)) {
    const extension = file.slice(file.lastIndexOf('.')).toLowerCase();
    const analysed = input.analysedExtensions ?? [];
    if (analysed.length > 0 && !analysed.includes(extension)) {
      return { reason: 'unsupported_language', detail: `${extension || 'no extension'} is not analysed by any scanner in this configuration` };
    }
    return { reason: 'not_read', detail: `${file} was not among the files the scanner read` };
  }
  return null;
}

function standardOf(outcomes: SuiteCaseResult[], unlabelled: number): StandardMetrics {
  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  for (const entry of outcomes) {
    if (entry.outcome === 'excluded' || entry.outcome === 'unscored') continue;
    const flagged = entry.outcome === 'caught';
    if (entry.positive) {
      if (flagged) tp += 1;
      else fn += 1;
    } else if (flagged) fp += 1;
    else tn += 1;
  }
  return {
    tp,
    fn,
    tn,
    fp,
    unlabelled,
    tpr: ratio(tp, tp + fn),
    fpr: ratio(fp, fp + tn),
    precision: ratio(tp, tp + fp),
    score: tp + fn === 0 || fp + tn === 0 ? null : ratio(tp, tp + fn)! - ratio(fp, fp + tn)!,
  };
}

/**
 * Scores one run.
 *
 * `flagged` is decided once, per case, by the CWE-matched rule; the file-only
 * view re-decides it without the CWE so the two totals can be printed together.
 */
export function scoreSuite(input: SuiteScoringInput): SuiteScoring {
  const cweMode: CweMatch = input.cweTagMode ?? 'first';
  const wanted = new Set(input.cases.map((entry) => entry.id));
  const byFile = new Map<string, SuiteCase[]>();
  for (const entry of input.cases) {
    for (const file of entry.where.files) {
      const list = byFile.get(file) ?? [];
      list.push(entry);
      byFile.set(file, list);
    }
  }

  const hitsByCase = new Map<string, SuiteFinding[]>();
  const hitsByCaseFileOnly = new Map<string, SuiteFinding[]>();
  const unlabelled: SuiteScoring['unlabelled'] = [];
  /**
   * What the suite's labels say about each finding.
   *
   * `true` is a finding on the place a positive label describes, with the CWE it
   * names; `false` is a finding on a labelled place that the label does not
   * describe — a hit on a safe file, or a hit on a vulnerable file under some
   * other CWE than the one the suite planted there.
   */
  const truth = new Map<SuiteFinding, 'true' | 'false' | 'unlabelled'>();
  /** Findings whose every label the sample left out: in no frame at all. */
  const sampledOut = new Set<SuiteFinding>();
  for (const finding of input.findings) {
    // A case a sample left out was never scored, so nothing about its findings
    // is a claim: counting them would mix the sampled frame with the scored one
    // inside a single result.
    const all = finding.file ? (byFile.get(finding.file) ?? []) : [];
    const owners = all.filter((entry) => !input.unscored?.has(entry.id));
    if (all.length > 0 && owners.length === 0) {
      // Every label this finding could speak to was left out of the sample, so
      // it is neither a claim nor a finding in unlabelled code.
      truth.set(finding, 'unlabelled');
      sampledOut.add(finding);
      continue;
    }
    truth.set(finding, owners.some((entry) => entry.positive && matchesCase(entry, finding, { cwe: cweMode })) ? 'true' : owners.length === 0 ? 'unlabelled' : 'false');
    if (owners.length === 0) {
      unlabelled.push({ file: finding.file ?? '', line: finding.line, rule: finding.rule, cwe: finding.cwe, state: finding.state });
      continue;
    }
    for (const entry of owners) {
      if (matchesCase(entry, finding, { cwe: cweMode })) {
        const list = hitsByCase.get(entry.id) ?? [];
        list.push(finding);
        hitsByCase.set(entry.id, list);
      }
      if (matchesCase(entry, finding, { cwe: false })) {
        const list = hitsByCaseFileOnly.get(entry.id) ?? [];
        list.push(finding);
        hitsByCaseFileOnly.set(entry.id, list);
      }
    }
  }

  const outcomes: SuiteCaseResult[] = [];
  const exclusions: SuiteScoring['exclusions'] = [];
  const falseNegatives: SuiteScoring['falseNegatives'] = [];
  for (const entry of [...input.cases].sort((a, b) => a.id.localeCompare(b.id))) {
    if (!wanted.has(entry.id)) continue;
    const base = { case: entry.id, category: entry.category, cwe: entry.where.cwes[0] ?? null, positive: entry.positive };
    if (input.unscored?.has(entry.id)) {
      outcomes.push({ ...base, outcome: 'unscored', hits: 0, state: null, first: null, why: 'not in the sample' });
      continue;
    }
    const excluded = exclusionFor(entry, input);
    if (excluded) {
      outcomes.push({ ...base, outcome: 'excluded', hits: 0, state: null, first: null, why: `${excluded.reason}: ${excluded.detail}` });
      exclusions.push({ case: entry.id, reason: excluded.reason, detail: excluded.detail });
      continue;
    }
    const hits = hitsByCase.get(entry.id) ?? [];
    if (hits.length > 0) {
      const best = hits.reduce((winner, finding) => ((STATE_RANK[finding.state] ?? 0) > (STATE_RANK[winner.state] ?? 0) ? finding : winner));
      outcomes.push({
        ...base,
        outcome: 'caught',
        hits: hits.length,
        state: best.state,
        first: best.file ? { file: best.file, line: best.line, rule: best.rule, state: best.state } : null,
        why: null,
      });
      continue;
    }
    const why = whyMissed(entry, input);
    outcomes.push({ ...base, outcome: 'missed', hits: 0, state: null, first: null, why });
    if (entry.positive) falseNegatives.push({ case: entry.id, category: entry.category, why });
  }

  // The file-only view needs a second pass: an outcome that was `missed` under
  // the CWE rule may still have been flagged by file.
  const fileOnlyOutcomes = outcomes.map((entry) => {
    if (entry.outcome !== 'missed' && entry.outcome !== 'caught') return entry;
    const hits = hitsByCaseFileOnly.get(entry.case) ?? [];
    if (hits.length === 0) return { ...entry, outcome: 'missed' as CaseOutcome };
    const best = hits.reduce((winner, finding) => ((STATE_RANK[finding.state] ?? 0) > (STATE_RANK[winner.state] ?? 0) ? finding : winner));
    return { ...entry, outcome: 'caught' as CaseOutcome, hits: hits.length, state: best.state };
  });

  const scored = outcomes.filter((entry) => entry.outcome === 'caught' || entry.outcome === 'missed');
  const standard = standardOf(scored, unlabelled.length);
  const standardByFile = standardOf(fileOnlyOutcomes.filter((entry) => entry.outcome === 'caught' || entry.outcome === 'missed'), unlabelled.length);

  const byState: Record<string, number> = {
    exploitable: 0,
    reachable: 0,
    present: 0,
    unreachable: 0,
    not_applicable: 0,
    unknown: 0,
  };
  let stateReached = 0;
  for (const finding of input.findings) {
    const key = finding.state in byState ? finding.state : 'unknown';
    byState[key] = (byState[key] ?? 0) + 1;
    if (key !== 'unknown') stateReached += 1;
  }

  let evidenceCases = 0;
  let caughtPositives = 0;
  for (const entry of scored) {
    if (!entry.positive) continue;
    if (entry.outcome !== 'caught') continue;
    caughtPositives += 1;
    if (entry.state && EVIDENCED.has(entry.state)) evidenceCases += 1;
  }

  // Claim accuracy: the second axis. Only a state that asserts something the
  // label can check is counted; `present` and `unknown` are the product saying
  // what it did and did not establish, and they are counted as unclaimed.
  let asserted = 0;
  let confirmed = 0;
  let refuted = 0;
  let unclaimed = 0;
  let overclaim = 0;
  let falseDenial = 0;
  let falsePositiveFindings = 0;
  for (const finding of input.findings) {
    if (sampledOut.has(finding)) continue;
    const verdict = truth.get(finding) ?? 'unlabelled';
    if (verdict === 'false') falsePositiveFindings += 1;
    if (!ASSERTING.has(finding.state)) {
      unclaimed += 1;
      continue;
    }
    // An assertion about a place no label describes is unanswerable, not wrong.
    if (verdict === 'unlabelled') continue;
    asserted += 1;
    const assertsPresent = EVIDENCED.has(finding.state);
    if ((assertsPresent && verdict === 'true') || (!assertsPresent && verdict === 'false')) {
      confirmed += 1;
      continue;
    }
    refuted += 1;
    if (assertsPresent) overclaim += 1;
    else falseDenial += 1;
  }

  const ambiguous = ambiguousOf(input.findings, truth);

  const proof = input.proof;
  const proofAttempted = proof?.attempted ?? 0;
  const proofProven = proof?.proven ?? 0;

  return {
    outcomes,
    completeness: {
      labelled: input.cases.length,
      scored: scored.length,
      caught: outcomes.filter((entry) => entry.outcome === 'caught').length,
      missed: outcomes.filter((entry) => entry.outcome === 'missed').length,
      excluded: outcomes.filter((entry) => entry.outcome === 'excluded').length,
      unscored: outcomes.filter((entry) => entry.outcome === 'unscored').length,
    },
    standard,
    standardByFile,
    evidence: {
      findings: input.findings.length,
      byState,
      stateReached,
      stateReachedRate: ratio(stateReached, input.findings.length),
      evidenceCases,
      evidenceCaseRate: ratio(evidenceCases, caughtPositives),
      proofAttempted,
      proofProven,
      proofRefuted: proof?.refuted ?? 0,
      // Never folded into `proven`: a proof harness that did not run says
      // nothing, and counting it either way invents a number.
      proofInconclusive: proof?.inconclusive ?? 0,
      proofRate: proofAttempted === 0 ? null : proofProven / proofAttempted,
      abstained: standard.fn,
    },
    claims: {
      asserted,
      confirmed,
      refuted,
      accuracy: ratio(confirmed, asserted),
      overclaim,
      falsePositiveFindings,
      overclaimRate: ratio(overclaim, falsePositiveFindings),
      falseDenial,
      unclaimed,
    },
    ambiguous,
    perCategory: perCategory(scored),
    falseNegatives: falseNegatives.sort((a, b) => a.case.localeCompare(b.case)),
    exclusions: exclusions.sort((a, b) => a.case.localeCompare(b.case)),
    unlabelled: unlabelled.sort((a, b) => (a.file + String(a.line ?? 0)).localeCompare(b.file + String(b.line ?? 0))),
  };
}

/**
 * Findings a reviewer cannot tell apart.
 *
 * Groups the labelled findings of each file by their state word. A group holding
 * both a finding that matches the label and one that does not is the case worth
 * publishing: the output says the same thing about two findings, one is the real
 * vulnerability and one is noise, and nothing in what a person reads separates
 * them.
 */
function ambiguousOf(findings: SuiteFinding[], truth: Map<SuiteFinding, 'true' | 'false' | 'unlabelled'>): AmbiguousStates {
  const groups = new Map<string, { file: string; state: string; trueRules: Set<string>; falseRules: Set<string> }>();
  for (const finding of findings) {
    const verdict = truth.get(finding) ?? 'unlabelled';
    if (verdict === 'unlabelled' || finding.file === null) continue;
    const key = `${finding.file}\u0000${finding.state}`;
    const group = groups.get(key) ?? { file: finding.file, state: finding.state, trueRules: new Set<string>(), falseRules: new Set<string>() };
    (verdict === 'true' ? group.trueRules : group.falseRules).add(finding.rule ?? `${finding.scanner}-unnamed`);
    groups.set(key, group);
  }
  const pairs = [...groups.values()].filter((group) => group.trueRules.size > 0 && group.falseRules.size > 0);
  return {
    pairs: pairs.length,
    findings: pairs.reduce((total, group) => total + group.trueRules.size + group.falseRules.size, 0),
    files: new Set(pairs.map((group) => group.file)).size,
    examples: pairs
      .sort((a, b) => a.file.localeCompare(b.file) || a.state.localeCompare(b.state))
      .slice(0, 3)
      .map((group) => ({ file: group.file, state: group.state, trueRules: [...group.trueRules].sort(), falseRules: [...group.falseRules].sort() })),
  };
}

/** What ran instead of a detection, so a silence is not mistaken for a clean scan. */
function whyMissed(entry: SuiteCase, input: SuiteScoringInput): string {
  const file = entry.where.files[0] ?? '';
  const onFile = input.findings.filter((finding) => finding.file === file);
  if (onFile.length === 0) return `no finding on ${file}`;
  const cwes = [...new Set(onFile.map((finding) => cweNumber(finding.cwe) ?? 'none'))].sort();
  return `${onFile.length} finding(s) on ${file} under CWE ${cwes.join(', ')}, none matching ${entry.where.cwes.join('/')}`;
}

function perCategory(outcomes: SuiteCaseResult[]): CategoryScore[] {
  const buckets = new Map<string, SuiteCaseResult[]>();
  for (const entry of outcomes) {
    const list = buckets.get(entry.category) ?? [];
    list.push(entry);
    buckets.set(entry.category, list);
  }
  return [...buckets.entries()]
    .map(([category, entries]) => ({
      category,
      cases: entries.length,
      positives: entries.filter((entry) => entry.positive).length,
      ...standardOf(entries, 0),
    }))
    .sort((a, b) => a.category.localeCompare(b.category));
}
