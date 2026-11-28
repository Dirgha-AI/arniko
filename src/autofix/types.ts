/**
 * What a fix is, and what it means when there is not one.
 *
 * Two models shaped this. Semgrep's rule-defined fixes attach a replacement to
 * a detection, and its own history explains why the replacement is built from a
 * parse tree rather than from text: a text substitution on `f(, secure=True)`
 * produced `f(, secure=True, 5)`, which is not Python. OpenRewrite's recipes
 * add the rest — a precondition that decides whether the recipe runs at all, a
 * patch produced by diffing the original tree with the changed one, and a
 * requirement that the recipe is idempotent and never mutates its input.
 *
 * Arniko's own defect class supplies the third rule, and it is the one that
 * decides this file's shape. A fixer that cannot read a file must not answer
 * the same way as a fixer that read it and found nothing to do. So every
 * finding leaves this engine with exactly one status, the status says which of
 * those two happened, and `AutofixReport.complete` is false whenever any
 * finding went unread.
 */

import type { ScanFinding } from '../types/index.js';

/** The code languages a recipe can read. */
export type AutofixLanguage = 'py' | 'js' | 'ts';

/**
 * Why a finding did or did not get a patch.
 *
 * `patched` is the only status that carries a diff. Every other status carries
 * a `reason`, and each one names a different fact, so a caller can tell
 * "no rule covers this class" from "a rule covers it and this site is not safe
 * to rewrite" from "the file did not parse".
 */
export type FixStatus =
  /** A patch was produced, and the patched source parsed again. */
  | 'patched'
  /** A recipe covers this class, and this site cannot be rewritten unambiguously. */
  | 'declined'
  /** A recipe covers this class and language, and matched nothing at the reported line. */
  | 'site-not-found'
  /** No recipe claims this finding's rule id, class or CWE. */
  | 'no-recipe'
  /** The file's language has no parser or no recipe here, so nothing was read. */
  | 'unsupported-language'
  /** A parser exists and failed on this file. Nothing was patched. */
  | 'unparsed'
  /** The finding carries no file, or no line inside that file. */
  | 'not-located'
  /** The file named by the finding could not be read. */
  | 'file-unreadable'
  /** Edits were built and the result did not parse, or two edits collided. */
  | 'rejected';

/**
 * A range of the original source replaced by `text`.
 *
 * The unit is a JavaScript string index, which is what this tree-sitter binding
 * counts for a position. It is not a byte offset, and a caller writing a recipe
 * with `Buffer.byteLength` in it will splice the wrong text on any line with a
 * non-ASCII character before the edit.
 */
export interface Edit {
  /** Inclusive string index into the original source. */
  start: number;
  /** Exclusive string index into the original source. */
  end: number;
  text: string;
}

/**
 * One place in a file a recipe recognises.
 *
 * A match with a non-empty `edits` is a fix. A match with `decline` is a site
 * the recipe read and refused; the sentence says why. A match with neither is
 * a defect in the recipe, which is why the engine rejects it rather than
 * treating it as "nothing to do".
 */
export interface RecipeMatch {
  /** First and last 0-based row the match covers, for locating it against a finding. */
  startRow: number;
  endRow: number;
  edits: Edit[];
  /** Why this site is not rewritten. Set when `edits` is empty. */
  decline?: string;
  /**
   * What a person must do after the patch lands. Today the only note is a
   * variable the fix moved out of the source, which the operator has to set.
   */
  note?: { requiresEnvironmentVariable?: string };
}

/** What a recipe is given: the parsed file and the finding that pointed at it. */
export interface RecipeContext {
  /** The finding's site, 1-based, as the scanner reported it. */
  line: number;
  finding: ScanFinding;
  /** The parsed source, so a recipe reads the tree and not a regular expression. */
  text: string;
  root: TsNodeLike;
  /** String index of each row's first character. */
  lineStarts: number[];
  language: AutofixLanguage;
}

/** The subset of a tree-sitter node a recipe needs. */
export interface TsNodeLike {
  /** Stable per-tree node identity, so two nodes can be compared. */
  id: number;
  type: string;
  text: string;
  startPosition: { row: number; column: number };
  endPosition: { row: number; column: number };
  namedChildren: TsNodeLike[];
  children: TsNodeLike[];
  parent: TsNodeLike | null;
  childForFieldName(name: string): TsNodeLike | null;
  hasError: boolean;
}

/**
 * A fix for one class of defect.
 *
 * `target` is the precondition: a finding that no target field matches is never
 * handed to `visit`. `visit` walks the tree and returns every site it
 * recognises, whether or not each site can be fixed, so that a refusal is a
 * recorded decision rather than an absence.
 */
export interface AutofixRecipe {
  /** Stable id, in the rule namespace: `arniko.autofix.<class>`. */
  id: string;
  /** One line a person reads in the report. */
  title: string;
  /** The defect class, in the vocabulary the rule packs use. */
  class: string;
  /** Detections this recipe reads. At least one field must match the finding. */
  target: {
    /** Rule-id prefixes, e.g. `arniko.weak-crypto`. */
    ruleIdPrefixes?: readonly string[];
    /** Bare CWE numbers, e.g. `328`. */
    cwes?: readonly string[];
  };
  languages: readonly AutofixLanguage[];
  /** What the patch changes, in one sentence, for a reviewer reading the diff. */
  rationale: string;
  visit: (ctx: RecipeContext) => RecipeMatch[];
}

/** One file's change, with every detection that asked for it. */
export interface AutofixPatch {
  /** The path as the finding reported it. */
  file: string;
  /** Unified diff of the whole change to this file. */
  diff: string;
  /** Bytes added and removed, so a caller can rank patches. */
  additions: number;
  deletions: number;
  /** True when the engine wrote this patch to disk. */
  written?: boolean;
  /** The detections this patch answers, in input order. */
  appliedBy: Array<{
    findingId: string;
    /** The scanner's rule that fired. */
    ruleId: string | null;
    /** The recipe that produced this site's edit. */
    recipeId: string;
    /** Set when the recipe moved a value out of the source. */
    requiresEnvironmentVariable: string | null;
  }>;
}

/** What happened to one finding. */
export interface FixOutcome {
  findingId: string;
  file: string | null;
  line: number | null;
  ruleId: string | null;
  status: FixStatus;
  /** The recipe that handled the finding, when one was selected. */
  recipeId: string | null;
  /** Present whenever `status` is not `patched`; never empty. */
  reason?: string;
  /** The patch this finding is part of, when `status` is `patched`. */
  patchFile?: string;
}

/** Counts by status. Every finding lands in exactly one bucket. */
export interface AutofixSummary {
  considered: number;
  patched: number;
  declined: number;
  siteNotFound: number;
  noRecipe: number;
  unsupportedLanguage: number;
  unparsed: number;
  notLocated: number;
  fileUnreadable: number;
  rejected: number;
}

export interface AutofixReport {
  outcomes: FixOutcome[];
  patches: AutofixPatch[];
  summary: AutofixSummary;
  /**
   * True only when every finding's source was actually parsed and read.
   *
   * An unparseable file, an unsupported language, a missing location and a
   * rejected patch all make this false. `declined`, `site-not-found` and
   * `no-recipe` do not: those are answers about code that was read.
   */
  complete: boolean;
  /** The sentences that make `complete` false, one per cause. */
  gaps: string[];
}

export interface AutofixOptions {
  /** Directory the findings' file paths are resolved against. Defaults to the process cwd. */
  root?: string;
  /**
   * Recipes to run instead of the built-in set. Used by a caller that ships its
   * own rules, and by the tests that prove the guards fire.
   */
  recipes?: readonly AutofixRecipe[];
  /** Write each patch to disk. Default false: the report holds the diffs and nothing is touched. */
  write?: boolean;
}
