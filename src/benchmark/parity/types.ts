/**
 * The parity benchmark's vocabulary.
 *
 * A parity case is a small tree with a known planted issue, or a clean control,
 * and the scanners that are responsible for it. The labels are data, written
 * before the first run: scoring compares findings with what the case says was
 * planted, never with what a scanner happened to report.
 */

/** The five capability classes this benchmark plants issues in. */
export const PARITY_CATEGORIES = ['secret', 'vuln-package', 'sast', 'iac', 'container'] as const;
export type ParityCategory = (typeof PARITY_CATEGORIES)[number];

/** How a category is written in a report. */
export const PARITY_CATEGORY_LABELS: Record<ParityCategory, string> = {
  secret: 'secret',
  'vuln-package': 'vuln/package',
  sast: 'SAST',
  iac: 'IaC',
  container: 'container',
};

/** A case carries a planted issue, or is a control that must stay clean. */
export const CASE_KINDS = ['planted', 'clean'] as const;
export type CaseKind = (typeof CASE_KINDS)[number];

/** How far from a labelled line a finding may land and still match a planted issue. */
export const PARITY_LINE_WINDOW = 2;

/**
 * One issue a case plants.
 *
 * `file` and `line` are optional because some scanners report a package or a
 * whole resource rather than an attribute: a dependency finding names an
 * advisory, not a line in the lockfile, and an IaC finding is reported on the
 * resource's first line. What always stays is `rule`, the scanner's own id for
 * the check, so a finding about something else in the same file cannot count.
 */
export interface PlantedIssue {
  id: string;
  file?: string;
  line?: number;
  rule?: string;
}

/** `case.json`, committed beside a case's tree. */
export interface CaseLabel {
  id: string;
  category: ParityCategory;
  kind: CaseKind;
  /** Scanner ids that run on this case. */
  scanners: string[];
  planted: PlantedIssue[];
  /** Advisory directories per ecosystem, relative to the case directory. */
  advisories?: Record<string, string>;
}

/** A label with the paths it describes resolved. */
export interface ParityCase {
  label: CaseLabel;
  /** Directory holding `case.json`, absolute. */
  directory: string;
  /** The tree that is scanned, absolute. */
  tree: string;
  /** Ecosystem to advisory directory, absolute. */
  advisories: Record<string, string>;
}

/** One file's entry in the manifest. */
export interface ManifestFile {
  path: string;
  sha256: string;
}

/**
 * `manifest.json`: the corpus pinned by content.
 *
 * It lists every file under `cases/`, so a fixture edited without a manifest
 * update, a file added, and a file removed are all caught before a scan runs.
 */
export interface ParityManifest {
  schema: 'arniko.parity-manifest/1';
  corpus: string;
  version: string;
  files: ManifestFile[];
}

export interface ManifestLoad {
  manifest: ParityManifest;
  /** SHA-256 over the sorted (path, digest) pairs. */
  digest: string;
  /** Every problem found, so one run reports all of them. */
  problems: string[];
}

/** A finding as the benchmark records it: the scanner's own words, no timestamps. */
export interface ParityFinding {
  scanner: string;
  rule: string | null;
  severity: string;
  file: string | null;
  line: number | null;
  title: string;
  cwe: string | null;
}

/** One rule pack a scanner applied, named and digested. */
export interface ParityRulePack {
  id: string;
  version: string | null;
  digest: string | null;
}

/** What one scanner said about one tree. */
export interface ScannerRun {
  scanner: string;
  status: 'completed' | 'skipped' | 'failed';
  reason: string | null;
  findings: ParityFinding[];
  rulePacks: ParityRulePack[];
}

/** The raw artifact written per case and scanner. */
export interface RawArtifact {
  schema: 'arniko.parity-raw/1';
  case: string;
  category: ParityCategory;
  scanner: string;
  status: ScannerRun['status'];
  reason: string | null;
  findings: ParityFinding[];
  rulePacks: ParityRulePack[];
}

/** A scanner's metadata, which decides which categories it may answer. */
export interface ParityScannerMeta {
  id: string;
  label: string;
  transport: 'in-process' | 'external';
  covers: ParityCategory[];
}

/** What a scanner needs from the run beside the tree. */
export interface ScannerContext {
  /** A built advisory database, or null when no case names advisories. */
  advisoryDatabase: string | null;
}

/** One scanner that can run over a tree. */
export interface ParityScanner {
  readonly id: string;
  run(tree: string, context: ScannerContext): Promise<ScannerRun>;
}

/** The outcome of running the corpus. */
export interface ParityRun {
  cases: ParityCase[];
  /** case id -> scanner id -> run. */
  runs: Map<string, Map<string, ScannerRun>>;
  /** One status per scanner across every case it ran on. */
  scannerStatus: Map<string, { status: ScannerRun['status']; reason: string | null }>;
  /** The advisory database's ecosystems and record counts, when one was built. */
  database: Array<{ ecosystem: string; records: number }> | null;
}

/** One planted issue and what the scanners did about it. */
export interface IssueOutcome {
  case: string;
  category: ParityCategory;
  issue: PlantedIssue;
  detected: boolean;
  /** Scanner ids whose findings matched. */
  matched_by: string[];
}

/** Detection numbers for one category or the whole corpus. */
export interface ParityDetection {
  cases: number;
  planted_cases: number;
  clean_cases: number;
  planted: number;
  detected: number;
  missed: number;
  /** detected / planted, null when nothing was planted. */
  recall: number | null;
  /** Findings on clean controls. */
  false_positives: number;
  /** detected / (detected + false positives), null when both are zero. */
  precision: number | null;
  /** Every finding the scanners reported, including unmatched ones. */
  findings: number;
  /** Findings in planted trees that matched no planted issue. */
  unmatched: number;
}

export interface CategoryScore extends ParityDetection {
  category: ParityCategory;
}

/** One cell of the category-by-scanner matrix. */
export interface CoverageCell {
  category: ParityCategory;
  scanner: string;
  /** Whether a case in this category asked this scanner to run. */
  configured: boolean;
  status: 'ran' | 'missing' | 'failed' | 'not-configured';
  reason: string | null;
  /** Planted issues in this category this scanner's findings matched. */
  detected: number;
  /** Planted issues in this category. */
  planted: number;
}

/** A planted issue nothing detected: the false-clean the gate refuses. */
export interface GateFailure {
  case: string;
  issue: string;
  category: ParityCategory;
  reason: string;
}

export interface ParityGate {
  pass: boolean;
  requirement: string;
  failures: GateFailure[];
}

/** One thing this benchmark explicitly does not prove. */
export interface NonCoverageItem {
  id: string;
  statement: string;
  why: string;
}

/** The scorecard written as JSON. */
export interface ParityScorecard {
  schema: 'arniko.parity-scorecard/1';
  corpus: {
    id: string;
    version: string;
    digest: string;
    cases: number;
    planted_cases: number;
    clean_cases: number;
    files: number;
    categories: ParityCategory[];
  };
  engine: { name: 'arniko'; version: string };
  scanners: Array<{
    id: string;
    label: string;
    transport: ParityScannerMeta['transport'];
    status: ScannerRun['status'];
    reason: string | null;
  }>;
  database: Array<{ ecosystem: string; records: number }> | null;
  categories: CategoryScore[];
  overall: ParityDetection;
  coverage: CoverageCell[];
  issues: IssueOutcome[];
  false_clean: GateFailure[];
  gate: ParityGate;
  non_coverage: NonCoverageItem[];
}
