/**
 * The extension SDK's types.
 *
 * Three ways to write a check, one outcome vocabulary:
 *
 * - **Declarative** (`arniko.check/1`): a document that names files and a text
 *   pattern. It covers a source-level check without code.
 * - **Infrastructure pack** (`*.iac.yaml`): the format the shipped IaC checks
 *   use, loaded by the same schema and run by the same engine.
 * - **Plugin**: a module that exports `defineCheck({...})` and does whatever the
 *   declarative form cannot.
 *
 * Both produce the same `CheckOutcome`, so the runner, the harness and the scan
 * pipeline treat them identically. The outcome distinguishes three things that a
 * boolean cannot: found something (`completed` with findings), ran and found
 * nothing (`completed` with none and files examined), and did not run
 * (`skipped`/`failed` with a reason).
 */

import type { FailureKind, Severity } from '../contract/types.js';
import type { Lang } from '../graph/types.js';
import type { ScanFinding } from '../types/index.js';

export type CheckStatus = 'completed' | 'skipped' | 'failed';
export type Confidence = 'low' | 'medium' | 'high';
/** JSON-compatible authoring data. No control-plane or execution meaning is attached. */
export type RuleMetadataValue = string | number | boolean | null | readonly RuleMetadataValue[] | { readonly [key: string]: RuleMetadataValue };

/** A regular expression over the lines of a text file. */
export interface TextCondition {
  kind: 'text';
  /** JavaScript regular expression source, without delimiters. */
  pattern: string;
  /** `i` for case-insensitive, `m`, `s`, `u`. Anything else is refused. */
  flags?: string;
  /** Opts this condition into display-bound capture rendering of `$NAME` in the finding title. */
  captures?: boolean;
  /** Match against the whole file instead of line by line. */
  multiline?: boolean;
}

/** One expectation in a check's own examples, run by `arniko check test`. */
export interface ExpectedFinding {
  file: string;
  line?: number;
}

/** A fixture and what the check must report on it. */
export interface CheckExample {
  name: string;
  /** Relative path to file content. The harness writes these, then runs the check. */
  files: Readonly<Record<string, string>>;
  /** Required findings. An empty list means the check must report nothing. */
  expect: readonly ExpectedFinding[];
}

/** The declarative document, after validation. */
export interface DeclarativeCheck {
  version: string;
  id: string;
  name: string;
  severity: Severity;
  confidence?: Confidence;
  description: string;
  remediation?: string;
  cwe?: string;
  owasp?: string;
  references?: readonly string[];
  metadata?: Readonly<Record<string, RuleMetadataValue>>;
  targets: {
    include: readonly string[];
    exclude?: readonly string[];
  };
  /** Per-check path scope: narrows `targets` for this check alone. */
  paths?: {
    include?: readonly string[];
    exclude?: readonly string[];
  };
  match: {
    all?: readonly TextCondition[];
    any?: readonly TextCondition[];
  };
  examples?: readonly CheckExample[];
  /**
   * Native languages a rule collection rule selects. Absent on a check
   * document, whose files come from `targets`.
   */
  languages?: readonly Lang[];
}

/** A rule collection document, after validation: several rules under one `rules` key. */
export interface RuleCollection {
  version: string;
  source: string;
  /** Inclusive Arniko versions; distinct from the document version and plugin SDK range. */
  'min-version'?: string | undefined;
  'max-version'?: string | undefined;
  rules: DeclarativeCheck[];
}

/** A finding a plugin reports. Evidence is the check's own proof it looked. */
export interface PluginFinding {
  /** Path relative to the scan target. */
  file: string;
  /** 1-based line number of the evidence. */
  line: number;
  /** What is wrong here. Defaults to the check's name. */
  message?: string;
  /** The line or excerpt a reader can check. */
  evidence?: string;
  severity?: Severity;
}

/** What a plugin may read and report. */
export interface CheckContext {
  readonly checkId: string;
  readonly target: string;
  readonly files: {
    read(relativePath: string): Promise<string>;
    exists(relativePath: string): Promise<boolean>;
    glob(pattern: string): Promise<string[]>;
  };
  report(finding: PluginFinding): void;
  log(message: string): void;
}

/** The object a plugin module default-exports. */
export interface PluginDefinition {
  id: string;
  name: string;
  severity: Severity;
  confidence?: Confidence;
  /** The SDK range this plugin was written against, e.g. `^1.0.0`. */
  sdk: string;
  description?: string;
  remediation?: string;
  cwe?: string;
  owasp?: string;
  run(context: CheckContext): Promise<void | { findings: readonly PluginFinding[] }>;
  examples?: readonly CheckExample[];
}

/** One language member of a rule collection rule that names several languages. */
export interface MemberOutcome {
  language: string;
  status: CheckStatus;
  reason?: string;
  examined: { files: number };
  findings: number;
}

/** What one check produced. */
export interface CheckOutcome {
  id: string;
  name: string;
  severity: Severity;
  status: CheckStatus;
  reason?: string;
  failureKind?: FailureKind;
  findings: ScanFinding[];
  /** How much the check read. Zero files examined with no findings is not clean. */
  examined: { files: number; documents: number };
  /** Files the check was given but could not read. Named so a gap is never silent. */
  skipped: ReadonlyArray<{ file: string; reason: string }>;
  /**
   * Decisions the check could not make: an unresolved Terraform value, a
   * construct the reader does not know. Zero findings beside a non-zero count
   * here is not a clean tree, and the harness fails an example that claims it is.
   */
  undecided: number;
  durationMs: number;
  /**
   * Per-language accounting for a rule collection rule that names more than one
   * language: each member is dispatched and accounted for separately.
   */
  members?: ReadonlyArray<MemberOutcome>;
}

/** The aggregate of every check in a bundle. */
export interface CheckRun {
  status: CheckStatus;
  reason?: string;
  failureKind?: FailureKind;
  findings: ScanFinding[];
  checks: CheckOutcome[];
  examined: { files: number; documents: number };
}

/** A validation problem in a check document or plugin. */
export interface CheckIssue {
  source: string;
  path: string;
  message: string;
  severity: 'error' | 'warning';
}
