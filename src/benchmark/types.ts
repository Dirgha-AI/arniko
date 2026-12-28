/**
 * The benchmark's vocabulary: what a case says about itself, and what a scored
 * run says back.
 *
 * A label is written before the run and never derived from Arniko's output. The
 * types here are shaped so that is checkable: a case carries the ground truth it
 * was labelled with (category, CWE, whether it is reachable, the file and lines
 * a detection has to land on) and nothing that could have been read back off a
 * scan.
 */

/** The categories the product claims, and the corpus is grouped by. */
export const CATEGORIES = [
  'secrets',
  'command-injection',
  'sql-injection',
  'deserialization',
  'weak-crypto',
  'iac',
  'dependency',
  'buffer-overflow',
  'code-injection',
  'file-inclusion',
  'path-traversal',
  'template-injection',
  'weak-randomness',
  'xxe',
] as const;
export type Category = (typeof CATEGORIES)[number];

/**
 * The three kinds of tree a case may hold. `vulnerable` must be detected,
 * `safe` is the same code with the fix applied and must not be, and `negative`
 * is code that looks suspicious and is not — neither must produce a finding.
 */
export const TARGET_KINDS = ['vulnerable', 'safe', 'negative'] as const;
export type TargetKind = (typeof TARGET_KINDS)[number];

/** Where a detection has to land for the case to count as caught. */
export interface VulnerableSpec {
  /** Paths relative to the target directory. */
  files: string[];
  /**
   * Optional line numbers per file. When a file appears here, a finding on it
   * only counts within `LINE_WINDOW` lines of one of them; a file with no entry
   * counts on any line. Adapters differ on whether they report the sink line or
   * the call above it, so the window is explicit rather than implied by luck.
   */
  lines?: Record<string, number[]>;
}

/** How far from a labelled line a finding may land and still be that case. */
export const LINE_WINDOW = 2;

/**
 * `case.json`, committed beside a case's trees.
 *
 * `scanners` is what runs on the case — including on its safe twin and its
 * negative, which is where a false positive shows up. `expect` is the subset
 * that has to detect the vulnerable tree, and recall is scored against it, so
 * it is the product claim being measured rather than the list of scanners that
 * happened to work.
 */
export interface CaseLabel {
  id: string;
  category: Category;
  cwe: string | null;
  cve: string | null;
  /** True when the fixture really reaches the sink from an HTTP route or a CLI entry. */
  reachable: boolean;
  justification: string;
  /** ISO date the case joined the corpus. */
  added: string;
  /** The scanners this case runs; a subset of them must detect it. */
  scanners: string[];
  /** The scanners that should detect the vulnerable tree. Empty for a negative. */
  expect: string[];
  /**
   * Rule ids that identify the vulnerability, when a finding in the right file
   * is not enough on its own. A tree labelled without lines accepts any finding
   * in the file, so a check about something else — a missing HEALTHCHECK in the
   * same Dockerfile — would otherwise count as detecting it. Matched as a
   * case-insensitive substring of the scanner's own rule id.
   */
  rules?: string[];
  vulnerable: VulnerableSpec | null;
}

/** A label with the trees found beside it. */
export interface CorpusCase {
  label: CaseLabel;
  /** Directory holding `case.json`, absolute. */
  directory: string;
  targets: Partial<Record<TargetKind, string>>;
}

/** One finding, placed against the case that produced it. */
export interface ScoredFinding {
  case: string;
  target: TargetKind;
  scanner: string;
  /** The scanner's own rule or check id, when it named one. */
  rule: string | null;
  state: string;
  /** The CWE the scanner reported, when it named one; external suites match on it. */
  cwe?: string | null;
  file: string | null;
  line: number | null;
  /** True when the finding landed on the labelled vulnerability. */
  matched: boolean;
}

/** The scanners a scored target asked for, and what each one said it did. */
export interface TargetScanner {
  id: string;
  status: 'completed' | 'skipped' | 'failed';
  reason: string | null;
}

/** One scanned tree. */
export interface TargetRun {
  case: string;
  kind: TargetKind;
  scanners: TargetScanner[];
  findings: ScoredFinding[];
}

/** Detection numbers for one scanner, a pooled set of them, or the product. */
export interface Detection {
  /** Cases (or scanners, when pooled) the number is over. */
  expected: number;
  caught: number;
  missed: number;
  /** `caught / expected`, null when nothing was expected. */
  recall: number | null;
  true_positives: number;
  false_positives: number;
  precision: number | null;
  findings: number;
  /** Findings the pipeline could not analyse, and their share of `findings`. */
  unknown: number;
  unknown_rate: number | null;
}

export interface ScannerScore extends Detection {
  scanner: string;
  /** Scanners whose binary was missing, so their cases were excluded. */
  excluded: number;
}

/** What the product answered for the cases labelled reachable. */
export interface StateAccuracy {
  /** Cases labelled reachable that were caught, and so have a state to judge. */
  judged: number;
  exploitable: number;
  reachable: number;
  present: number;
  unknown: number;
  /** `unreachable` or `not_applicable`: the pipeline denied a case it should have confirmed. */
  other: number;
}

/** A case the run could not score, and why. */
export interface Exclusion {
  case: string;
  target: TargetKind;
  reason: string;
}

/** An expected detection that did not happen — the number this benchmark publishes first. */
export interface FalseNegative {
  case: string;
  category: Category;
  scanner: string;
  /** What ran instead, so a silence is not mistaken for a clean scan. */
  detail: string;
}

/** One (case, scanner) pair a run caught: the unit the regression check compares. */
export interface CaughtPair {
  case: string;
  scanner: string;
}

export interface BenchmarkResult {
  schema: 'arniko.benchmark/1';
  engine: { name: 'arniko'; version: string };
  generated_at: string;
  corpus: {
    cases: number;
    vulnerable: number;
    safe: number;
    negative: number;
    by_category: Record<string, number>;
    /** Sorted label ids; a case joining or leaving changes it. */
    digest: string;
  };
  /**
   * The rule pack opengrep ran, named and digested.
   *
   * Half of what a detection number means is which rules produced it, so the
   * corpus records its pack the way a suite records every configuration's. A
   * typed path in a document is not a record; this is.
   */
  rules: { source: string; digest: string };
  /** Whether the code graph ran, which decides whether a state can be reachable. */
  graph: 'on' | 'off';
  scanners: ScannerScore[];
  /** Every scanner's findings pooled. */
  overall: Detection;
  /** The same cases, counted once and caught if any scanner responsible for them caught it. */
  product: Detection;
  states: StateAccuracy;
  false_negatives: FalseNegative[];
  exclusions: Exclusion[];
  findings: ScoredFinding[];
}
