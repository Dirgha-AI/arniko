/**
 * The autofix engine.
 *
 * A finding comes in, the file it points at is read and parsed, every recipe
 * that claims its class is run against the parse tree, and the result is either
 * a diff or a recorded reason. The order is fixed and it matters: no finding is
 * answered before its file parsed, so "nothing to fix" is only ever said about
 * code this engine actually read.
 *
 * Patches are per file, not per finding. Two findings in one file produce one
 * diff, because writing two independent patches to one file would apply the
 * second to text the first had already changed. When two edits collide, the
 * first in input order is applied and the second is reported `rejected` with the
 * collision named, because its edit describes bytes the first one moved.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { FixRange, ScanFinding } from '../types/index.js';
import { unifiedDiff } from './diff.js';
import { applyEdits, editsCollide, languageOfFile, parseSource, type ParseOutcome } from './source.js';
import { deserializationRecipe } from './recipes/deserialization.js';
import { hardcodedCredentialRecipe } from './recipes/hardcodedCredential.js';
import { shellTrueRecipe } from './recipes/shellTrue.js';
import { tempFileRecipe } from './recipes/tempFile.js';
import { weakHashRecipe } from './recipes/weakHash.js';
import type {
  AutofixLanguage,
  AutofixOptions,
  AutofixPatch,
  AutofixRecipe,
  AutofixReport,
  AutofixSummary,
  Edit,
  FixOutcome,
  FixStatus,
  RecipeContext,
  RecipeMatch,
} from './types.js';

/**
 * Every recipe the engine knows, in the order a finding is offered to them.
 *
 * Order is a tie-break, not a priority: a finding whose rule id matches two
 * recipes is rare, and a fixed order keeps two runs over the same input equal.
 */
export const AUTOFIX_RECIPES: readonly AutofixRecipe[] = [
  deserializationRecipe,
  weakHashRecipe,
  hardcodedCredentialRecipe,
  shellTrueRecipe,
  tempFileRecipe,
];

/**
 * The recipe id a rule-defined fix is reported under.
 *
 * A rule's own `fix:` is not one of the recipes: it names the exact replacement
 * for the matched range, so no tree walk decides it. It still passes through
 * the same merge, parse check, diff and write path as a recipe's edit.
 */
export const RULE_DEFINED_FIX_ID = 'rule-defined-fix';

const RULE_DEFINED_FIX_RECIPE: AutofixRecipe = {
  id: RULE_DEFINED_FIX_ID,
  title: 'Rule-defined fix',
  class: 'rule-defined-fix',
  target: {},
  languages: ['py', 'js', 'ts'],
  rationale: 'Applies the replacement the rule itself declares.',
  visit: () => [],
};

/** A UTF-8 byte offset from the engine as a JavaScript string index. */
function byteOffsetToIndex(text: string, offset: number): number | null {
  if (!Number.isInteger(offset) || offset < 0) return null;
  const bytes = Buffer.from(text, 'utf8');
  if (offset > bytes.length) return null;
  const prefix = bytes.subarray(0, offset).toString('utf8');
  if (Buffer.byteLength(prefix, 'utf8') !== offset) return null;
  return prefix.length;
}

/** A 1-based line and byte column from the engine as a JavaScript string index. */
function lineColumnToIndex(text: string, line: number, column: number): number | null {
  if (!Number.isInteger(line) || line < 1 || !Number.isInteger(column) || column < 1) return null;
  const lines = text.split('\n');
  if (line > lines.length) return null;
  let index = 0;
  for (let i = 0; i < line - 1; i += 1) index += (lines[i] ?? '').length + 1;
  const lineText = lines[line - 1] ?? '';
  const bytes = Buffer.from(lineText, 'utf8');
  const byteColumn = column - 1;
  if (byteColumn > bytes.length) return null;
  const prefix = bytes.subarray(0, byteColumn).toString('utf8');
  if (Buffer.byteLength(prefix, 'utf8') !== byteColumn) return null;
  return index + prefix.length;
}

/** A fix range from an untrusted findings document, or null when its shape is wrong. */
export function parseFixRange(value: unknown): FixRange | null {
  if (!value || typeof value !== 'object') return null;
  const record = value as Record<string, unknown>;
  const point = (raw: unknown): { line: number; column: number; offset?: number } | null => {
    if (!raw || typeof raw !== 'object') return null;
    const entry = raw as Record<string, unknown>;
    const line = entry['line'];
    const column = entry['column'];
    const offset = entry['offset'];
    if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) return null;
    if (typeof column !== 'number' || !Number.isInteger(column) || column < 1) return null;
    if (offset !== undefined && (typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0)) return null;
    return { line, column, ...(offset !== undefined ? { offset } : {}) };
  };
  const start = point(record['start']);
  const end = point(record['end']);
  if (!start || !end) return null;
  return { start, end };
}

function ruleFixEdit(finding: ScanFinding, range: FixRange, text: string): { edit: Edit } | { reason: string } {
  const start =
    range.start.offset !== undefined
      ? byteOffsetToIndex(text, range.start.offset)
      : lineColumnToIndex(text, range.start.line, range.start.column);
  const end =
    range.end.offset !== undefined
      ? byteOffsetToIndex(text, range.end.offset)
      : lineColumnToIndex(text, range.end.line, range.end.column);
  if (start === null || end === null || end < start) {
    return {
      reason: `the rule's fix range (${range.start.line}:${range.start.column}-${range.end.line}:${range.end.column}) does not address text in the file, so the replacement was not applied`,
    };
  }
  return { edit: { start, end, text: finding.fix ?? '' } };
}

/** The bare CWE numbers a finding names, without titles or prefixes. */
export function cwesOf(finding: ScanFinding): string[] {
  const raw = String(finding.cwe ?? '').toUpperCase();
  const found = raw.match(/CWE-\d+/g);
  return found ? found.map((id) => id.replace('CWE-', '')) : [];
}

/** The scanner's own rule id, including the metadata fallback the contract uses. */
export function ruleIdOf(finding: ScanFinding): string | null {
  if (finding.ruleId) return finding.ruleId;
  const fromMetadata = finding.metadata?.ruleId;
  return typeof fromMetadata === 'string' ? fromMetadata : null;
}

/**
 * The recipes that claim this finding, by rule id first and by CWE second.
 *
 * A rule-id match wins outright: the rule knows which class it detected, and a
 * CWE can be shared between classes.
 */
export function recipesFor(finding: ScanFinding, recipes: readonly AutofixRecipe[] = AUTOFIX_RECIPES): AutofixRecipe[] {
  const ruleId = ruleIdOf(finding);
  if (ruleId) {
    const byRule = recipes.filter((recipe) =>
      (recipe.target.ruleIdPrefixes ?? []).some((prefix) => ruleId.startsWith(prefix)),
    );
    if (byRule.length > 0) return byRule;
  }
  const cwes = cwesOf(finding);
  return recipes.filter((recipe) => (recipe.target.cwes ?? []).some((cwe) => cwes.includes(cwe)));
}

interface Site {
  finding: ScanFinding;
  recipe: AutofixRecipe;
  match: RecipeMatch;
}

interface Answer {
  finding: ScanFinding;
  status: FixStatus;
  recipeId: string | null;
  reason?: string;
}

interface FileState {
  text: string;
  /** The bytes on disk, so a decode that lost them is caught. */
  byteLength: number;
  parsed: ParseOutcome | null;
  /** Set when the file could not be read at all. */
  error?: string;
}

function resolveFile(file: string, root: string): string {
  return path.isAbsolute(file) ? file : path.resolve(root, file);
}

function languageGap(file: string, recipes: readonly AutofixRecipe[]): string {
  const language = languageOfFile(file);
  if (!language) {
    return `no parser for ${path.extname(file) || 'a file with no extension'}, so its contents were not read`;
  }
  const ids = recipes.map((recipe) => recipe.id).join(', ');
  return `no recipe reads ${language} for this finding; the recipes that claim the class are ${ids}`;
}

function coversLine(match: RecipeMatch, line: number): boolean {
  return match.startRow <= line - 1 && line - 1 <= match.endRow;
}

function emptySummary(): AutofixSummary {
  return {
    considered: 0,
    patched: 0,
    declined: 0,
    siteNotFound: 0,
    noRecipe: 0,
    unsupportedLanguage: 0,
    unparsed: 0,
    notLocated: 0,
    fileUnreadable: 0,
    rejected: 0,
  };
}

const STATUS_BUCKET: Record<FixStatus, keyof AutofixSummary> = {
  patched: 'patched',
  declined: 'declined',
  'site-not-found': 'siteNotFound',
  'no-recipe': 'noRecipe',
  'unsupported-language': 'unsupportedLanguage',
  unparsed: 'unparsed',
  'not-located': 'notLocated',
  'file-unreadable': 'fileUnreadable',
  rejected: 'rejected',
};

/** Statuses that mean a finding went unread, so the run is not complete. */
const UNREAD: readonly FixStatus[] = [
  'unsupported-language',
  'unparsed',
  'not-located',
  'file-unreadable',
  'rejected',
  // No recipe examined this finding at all, so nothing about its site was read.
  // A report that called this complete would say "checked" about code no engine
  // opened, which is the defect this module exists to avoid.
  'no-recipe',
];

export async function autofixFindings(
  findings: readonly ScanFinding[],
  options: AutofixOptions = {},
): Promise<AutofixReport> {
  const root = options.root ?? process.cwd();
  const recipesOf = (finding: ScanFinding): AutofixRecipe[] => recipesFor(finding, options.recipes ?? AUTOFIX_RECIPES);
  const answers = new Map<string, Answer>();
  const files = new Map<string, FileState>();
  const sites: Site[] = [];

  const answer = (finding: ScanFinding, status: FixStatus, recipeId: string | null, reason?: string): void => {
    answers.set(finding.id, { finding, status, recipeId, ...(reason ? { reason } : {}) });
  };

  // Keyed by the absolute path, so `src/a.py` and `./src/a.py` are one file with
  // one patch instead of two patches and a lost write.
  const load = (file: string): FileState => {
    const key = path.resolve(root, file);
    const cached = files.get(key);
    if (cached) return cached;
    let state: FileState;
    try {
      const bytes = readFileSync(resolveFile(file, root));
      state = { text: bytes.toString('utf8'), byteLength: bytes.length, parsed: null };
    } catch (error) {
      state = { text: '', byteLength: 0, parsed: null, error: `the file could not be read: ${error instanceof Error ? error.message : String(error)}` };
    }
    files.set(key, state);
    return state;
  };

  for (const finding of findings) {
    const file = finding.location?.file ?? null;
    const line = typeof finding.location?.line === 'number' ? finding.location.line : null;

    if (!file || line === null) {
      answer(
        finding,
        'not-located',
        null,
        !file ? 'the finding names no file, so there is no source to patch' : 'the finding names no line, so the site inside the file is unknown',
      );
      continue;
    }

    // A rule-defined fix names the exact replacement for the matched range, so
    // it is applied before any recipe is consulted: the rule author's fix wins
    // over a generic recipe for the same class.
    if (typeof finding.fix === 'string') {
      const range = parseFixRange(finding.fixRange);
      if (!range) {
        const reason = finding.fixRange
          ? 'the rule defines a fix, but its range is malformed, so the replacement was not applied'
          : 'the rule defines a fix, but the finding carries no range to replace';
        answer(finding, 'rejected', RULE_DEFINED_FIX_ID, reason);
        continue;
      }
      const language = languageOfFile(file);
      if (!language) {
        answer(
          finding,
          'unsupported-language',
          RULE_DEFINED_FIX_ID,
          `the rule defines a fix, but no parser reads ${path.extname(file) || 'a file with no extension'} to verify the patched source; rule-defined fixes apply to .py, .js and .ts files`,
        );
        continue;
      }
      const state = load(file);
      if (state.error) {
        answer(finding, 'file-unreadable', RULE_DEFINED_FIX_ID, state.error);
        continue;
      }
      state.parsed ??= await parseSource(file, state.text, state.byteLength);
      const parsed = state.parsed;
      if (!parsed.ok) {
        answer(finding, 'unparsed', RULE_DEFINED_FIX_ID, parsed.reason);
        continue;
      }
      const built = ruleFixEdit(finding, range, state.text);
      if ('reason' in built) {
        answer(finding, 'rejected', RULE_DEFINED_FIX_ID, built.reason);
        continue;
      }
      sites.push({
        finding,
        recipe: RULE_DEFINED_FIX_RECIPE,
        match: {
          startRow: range.start.line - 1,
          endRow: range.end.line - 1,
          edits: [built.edit],
        },
      });
      continue;
    }

    const recipes = recipesOf(finding);
    if (recipes.length === 0) {
      answer(
        finding,
        'no-recipe',
        null,
        `no autofix recipe claims rule ${ruleIdOf(finding) ?? '(none)'} or CWE ${cwesOf(finding).join(', ') || '(none)'}`,
      );
      continue;
    }

    const language: AutofixLanguage | null = languageOfFile(file);
    const supported = language ? recipes.filter((recipe) => recipe.languages.includes(language)) : [];
    if (!language || supported.length === 0) {
      answer(finding, 'unsupported-language', recipes[0]?.id ?? null, languageGap(file, recipes));
      continue;
    }

    const state = load(file);
    if (state.error) {
      answer(finding, 'file-unreadable', supported[0]?.id ?? null, state.error);
      continue;
    }
    state.parsed ??= await parseSource(file, state.text, state.byteLength);
    const parsed = state.parsed;
    if (!parsed.ok) {
      answer(finding, 'unparsed', supported[0]?.id ?? null, parsed.reason);
      continue;
    }

    const ctx: RecipeContext = {
      line,
      finding,
      text: state.text,
      root: parsed.root,
      lineStarts: parsed.lineStarts,
      language,
    };

    let fixable: Site | null = null;
    let decline: string | null = null;
    let declinedBy: string | null = null;
    let broken = false;
    for (const recipe of supported) {
      let matches: RecipeMatch[];
      try {
        matches = recipe.visit(ctx);
      } catch (error) {
        answer(
          finding,
          'rejected',
          recipe.id,
          `recipe ${recipe.id} threw on ${file}:${line} (${error instanceof Error ? error.message : String(error)}), so nothing was read for this site`,
        );
        broken = true;
        break;
      }
      const covering = matches.filter((match) => coversLine(match, line));
      const withEdits = covering.find((match) => match.edits.length > 0);
      if (withEdits) {
        fixable = { finding, recipe, match: withEdits };
        break;
      }
      const refusal = covering.find((match) => match.decline)?.decline;
      if (refusal && !decline) {
        decline = refusal;
        declinedBy = recipe.id;
      }
    }

    if (broken) continue;
    if (fixable) {
      sites.push(fixable);
      continue;
    }
    if (decline) {
      answer(finding, 'declined', declinedBy ?? supported[0]?.id ?? null, decline);
      continue;
    }
    answer(
      finding,
      'site-not-found',
      supported[0]?.id ?? null,
      `no recipe matched a construct on line ${line} of ${file}; the file parsed, so this is a site the recipes do not recognise rather than a file nobody read`,
    );
  }

  // Merge every site by file, so one file yields one patch.
  const byFile = new Map<string, Site[]>();
  for (const site of sites) {
    const key = path.resolve(root, site.finding.location?.file ?? '');
    const bucket = byFile.get(key) ?? [];
    bucket.push(site);
    byFile.set(key, bucket);
  }

  const patches: AutofixPatch[] = [];
  for (const [key, fileSites] of byFile) {
    // The finding's own spelling is what the report shows, and the first one
    // wins so a caller can match the patch back to the input.
    const file = fileSites[0]?.finding.location?.file ?? key;
    const state = files.get(key);
    const parsedState = state?.parsed;
    if (!state || !parsedState?.ok) continue;

    const edits: Edit[] = [];
    const accepted: Site[] = [];
    for (const site of fileSites) {
      // Two findings can ask for the identical edit — one `import os` inserted
      // for two secrets in one file. That is one edit, not a conflict.
      const fresh = site.match.edits.filter(
        (edit) => !edits.some((existing) => existing.start === edit.start && existing.end === edit.end && existing.text === edit.text),
      );
      if (fresh.length === 0) {
        accepted.push(site);
        continue;
      }
      if (editsCollide([...edits, ...fresh])) {
        answer(site.finding, 'rejected', site.recipe.id, `the edit for this site overlaps another patch in ${file}, so neither was applied`);
        continue;
      }
      edits.push(...fresh);
      accepted.push(site);
    }
    if (accepted.length === 0) continue;

    let patched: string;
    try {
      patched = applyEdits(state.text, edits);
    } catch (error) {
      const reason = `the edits could not be applied: ${error instanceof Error ? error.message : String(error)}`;
      for (const site of accepted) answer(site.finding, 'rejected', site.recipe.id, reason);
      continue;
    }

    const after = patched;
    const reparsed = await parseSource(file, after);
    if (!reparsed.ok) {
      for (const site of accepted) {
        answer(site.finding, 'rejected', site.recipe.id, `the patched source did not parse (${reparsed.reason}), so the patch was discarded`);
      }
      continue;
    }

    const diff = unifiedDiff(state.text, after, { file });
    if (!diff) {
      for (const site of accepted) answer(site.finding, 'rejected', site.recipe.id, 'the edits produced no change in the file');
      continue;
    }

    const lines = diff.split('\n');
    const patch: AutofixPatch = {
      file,
      diff,
      additions: lines.filter((line) => line.startsWith('+') && !line.startsWith('+++')).length,
      deletions: lines.filter((line) => line.startsWith('-') && !line.startsWith('---')).length,
      appliedBy: accepted.map((site) => ({
        findingId: site.finding.id,
        ruleId: ruleIdOf(site.finding),
        recipeId: site.recipe.id,
        requiresEnvironmentVariable: site.match.note?.requiresEnvironmentVariable ?? null,
      })),
    };

    if (options.write) {
      const absolute = resolveFile(file, root);
      const relative = path.relative(root, absolute);
      if (relative.startsWith('..') || path.isAbsolute(relative)) {
        for (const site of accepted) answer(site.finding, 'rejected', site.recipe.id, `${file} is outside the root, so it was not written`);
        continue;
      }
      try {
        writeFileSync(absolute, after);
      } catch (error) {
        for (const site of accepted) {
          answer(site.finding, 'rejected', site.recipe.id, `${absolute} could not be written (${error instanceof Error ? error.message : String(error)}), so the patch was not applied`);
        }
        continue;
      }
      patch.written = true;
    }

    patches.push(patch);
    for (const site of accepted) answer(site.finding, 'patched', site.recipe.id);
  }

  const patchedBy = new Map<string, string>();
  for (const patch of patches) {
    for (const entry of patch.appliedBy) patchedBy.set(entry.findingId, patch.file);
  }

  const outcomes: FixOutcome[] = findings.map((finding) => {
    const result = answers.get(finding.id);
    const base = {
      findingId: finding.id,
      file: finding.location?.file ?? null,
      line: finding.location?.line ?? null,
      ruleId: ruleIdOf(finding),
    };
    if (!result) {
      // A finding with no answer is an engine defect, and it is reported as one
      // rather than silently counted as patchable.
      return { ...base, status: 'rejected', recipeId: null, reason: 'the engine produced no outcome for this finding' };
    }
    if (result.status === 'patched') {
      return { ...base, status: 'patched', recipeId: result.recipeId, patchFile: patchedBy.get(finding.id) };
    }
    return { ...base, status: result.status, recipeId: result.recipeId, reason: result.reason ?? 'no reason recorded' };
  });

  const summary = emptySummary();
  for (const outcome of outcomes) {
    summary.considered += 1;
    summary[STATUS_BUCKET[outcome.status]] += 1;
  }

  return {
    outcomes,
    patches,
    summary,
    complete: outcomes.every((outcome) => !UNREAD.includes(outcome.status)),
    gaps: outcomes
      .filter((outcome) => UNREAD.includes(outcome.status))
      .map((outcome) => `${outcome.file ?? '(no file)'}:${outcome.line ?? '-'} ${outcome.status}: ${outcome.reason ?? ''}`),
  };
}
