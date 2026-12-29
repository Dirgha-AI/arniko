/**
 * The engine that runs a declarative check over a target.
 *
 * Every rule here exists to keep three answers apart that a boolean would
 * collapse: the check found something, the check read the tree and found nothing,
 * and the check could not look. Findings come from a match that was read from a
 * file; a clean answer is only allowed when at least one file was read; a file
 * that could not be parsed fails the check instead of passing it.
 */

import { randomUUID } from 'node:crypto';
import { redactExcerpt } from '../contract/normalise.js';
import type { Severity } from '../contract/types.js';
import { getParser, hasErrorDeep, langOf, type TsParser } from '../graph/languages.js';
import type { Lang } from '../graph/types.js';
import type { ScanFinding } from '../types/index.js';
import { BinaryFileError, UnreadableFileError, type FileSet } from './files.js';
import { languageName } from './rules.js';
import type { CheckOutcome, DeclarativeCheck, TextCondition } from './types.js';

const MAX_EVIDENCE = 200;

export interface EngineOptions {
  /** Loads the native parser for a language. Injectable so a parser failure can be tested. */
  parserFor?: (lang: Lang) => Promise<TsParser>;
}

interface Hit {
  /** Absent when the format carries no positions, which text always does. */
  line?: number;
  evidence: string;
}

interface FindingSource {
  id: string;
  name: string;
  severity: Severity;
  description?: string;
  remediation?: string;
  cwe?: string;
  owasp?: string;
}

function truncate(text: string): string {
  const trimmed = text.trim();
  return trimmed.length > MAX_EVIDENCE ? `${trimmed.slice(0, MAX_EVIDENCE - 1)}…` : trimmed;
}

function lineOfOffset(content: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i += 1) {
    if (content[i] === '\n') line += 1;
  }
  return line;
}

function textHit(content: string, condition: TextCondition): Hit | null {
  let pattern: RegExp;
  try {
    pattern = new RegExp(condition.pattern, (condition.flags ?? '').replace(/g/g, ''));
  } catch {
    // Validation compiles every pattern at load. A pattern that fails here was
    // edited after validation, and refusing beats matching nothing.
    throw new Error(`the pattern '${condition.pattern}' does not compile`);
  }

  if (condition.multiline) {
    const match = pattern.exec(content);
    if (!match || typeof match.index !== 'number') return null;
    return { line: lineOfOffset(content, match.index), evidence: redactExcerpt(truncate(match[0])) };
  }

  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    if (pattern.test(line)) return { line: index + 1, evidence: redactExcerpt(truncate(line)) };
  }
  return null;
}

/** Builds the finding a check reports at one place. */
export function buildFinding(source: FindingSource, file: string, hit: Hit): ScanFinding {
  return {
    id: randomUUID(),
    tool: 'custom',
    severity: source.severity,
    title: source.name,
    description: source.description ?? '',
    remediation: source.remediation,
    evidence: hit.evidence,
    location: hit.line === undefined ? { file } : { file, line: hit.line },
    ruleId: source.id,
    cwe: source.cwe,
    owasp: source.owasp,
    category: 'extension',
  };
}

function outcome(
  check: { id: string; name: string; severity: Severity },
  status: CheckOutcome['status'],
  reason: string | undefined,
  startedAt: number
): CheckOutcome {
  return {
    id: check.id,
    name: check.name,
    severity: check.severity,
    status,
    reason,
    findings: [],
    examined: { files: 0, documents: 0 },
    skipped: [],
    undecided: 0,
    durationMs: Date.now() - startedAt,
  };
}

/**
 * Runs one declarative check.
 *
 * Conditions combine per file: every condition in `match.all` and at least one in
 * `match.any` must hit that same file, so a check naming two patterns reports a
 * file only where both hold.
 */
export async function evaluateDeclarative(
  check: DeclarativeCheck,
  files: FileSet,
  options: EngineOptions = {}
): Promise<CheckOutcome> {
  const startedAt = Date.now();
  const all = check.match.all ?? [];
  const any = check.match.any ?? [];
  const conditions: TextCondition[] = [...all, ...any];
  const declaredLanguages = check.languages && check.languages.length > 0 ? check.languages : null;

  const parsers = new Map<Lang, TsParser>();
  if (declaredLanguages) {
    const parserFor = options.parserFor ?? getParser;
    for (const lang of declaredLanguages) {
      try {
        parsers.set(lang, await parserFor(lang));
      } catch (error) {
        return {
          ...outcome(
            check,
            'failed',
            `the native parser for ${languageName(lang)} could not be loaded: ${
              error instanceof Error ? error.message : String(error)
            }`,
            startedAt
          ),
          failureKind: 'internal',
        };
      }
    }
  }

  let candidates: string[];
  try {
    // `paths` narrows the check's own file set: a file must match targets.include
    // and, when paths.include is given, paths.include too. paths.exclude removes
    // files from the set. Both are per check, unlike the CLI's target-wide filters.
    const pathsExclude = check.paths?.exclude ?? [];
    if (declaredLanguages) {
      const declared = new Set(declaredLanguages);
      candidates = (await files.list())
        .filter((file) => {
          const lang = langOf(file);
          return lang !== null && declared.has(lang);
        })
        .sort();
      if (check.paths && (pathsExclude.length > 0 || check.paths.include)) {
        const scoped = new Set(await files.match([...(check.paths.include ?? ['**'])], pathsExclude));
        candidates = candidates.filter((file) => scoped.has(file));
      }
    } else {
      candidates = await files.match([...check.targets.include], [...(check.targets.exclude ?? []), ...pathsExclude]);
      if (check.paths?.include) {
        const allowed = new Set(await files.match([...check.paths.include], []));
        candidates = candidates.filter((file) => allowed.has(file));
      }
    }
  } catch (error) {
    return {
      ...outcome(check, 'failed', error instanceof Error ? error.message : String(error), startedAt),
      failureKind: 'internal',
    };
  }

  if (candidates.length === 0) {
    if (declaredLanguages) {
      return outcome(check, 'skipped', `no file in the target is one of the declared languages (${declaredLanguages.map(languageName).join(', ')})`, startedAt);
    }
    const scope = check.paths?.include
      ? `targets.include (${check.targets.include.join(', ')}) and paths.include (${check.paths.include.join(', ')})`
      : `targets.include (${check.targets.include.join(', ')})`;
    return outcome(check, 'skipped', `no file matched ${scope}`, startedAt);
  }
  if (conditions.length === 0) {
    return { ...outcome(check, 'failed', 'the check has no conditions', startedAt), failureKind: 'internal' };
  }

  const findings: ScanFinding[] = [];
  const skipped: Array<{ file: string; reason: string }> = [];
  const examined = { files: 0, documents: 0 };

  for (const file of candidates) {
    let content: string;
    try {
      content = await files.read(file);
    } catch (error) {
      if (error instanceof BinaryFileError) {
        skipped.push({ file, reason: 'binary' });
        continue;
      }
      if (error instanceof UnreadableFileError) {
        return { ...outcome(check, 'failed', error.message, startedAt), failureKind: 'internal', examined, skipped };
      }
      throw error;
    }

    if (declaredLanguages) {
      const lang = langOf(file);
      const parser = lang ? parsers.get(lang) : undefined;
      if (!lang || !parser) {
        return {
          ...outcome(check, 'failed', `no native parser was loaded for ${file}`, startedAt),
          failureKind: 'internal',
          examined,
          skipped,
        };
      }
      const tree = parser.parse(content);
      if (hasErrorDeep(tree.rootNode)) {
        return {
          ...outcome(check, 'failed', `${file} does not parse as ${languageName(lang)}`, startedAt),
          failureKind: 'parse_error',
          examined,
          skipped,
        };
      }
    }
    examined.files += 1;

    const hits = conditions.map((condition) => textHit(content, condition));
    const allHit = all.every((_, index) => hits[index] !== null);
    const anyHit = any.length === 0 || any.some((_, index) => hits[all.length + index] !== null);
    if (!allHit || !anyHit) continue;
    const trigger = hits.find((hit): hit is Hit => hit !== null);
    if (trigger) findings.push(buildFinding(check, file, trigger));
  }

  findings.sort(
    (a, b) =>
      (a.location?.file ?? '').localeCompare(b.location?.file ?? '') ||
      (a.location?.line ?? 0) - (b.location?.line ?? 0)
  );

  if (examined.files === 0) {
    return {
      ...outcome(
        check,
        'skipped',
        skipped.length > 0
          ? `every matched file was skipped (${skipped.map((entry) => entry.file).join(', ')})`
          : 'no file matched the check',
        startedAt
      ),
      skipped,
    };
  }

  return {
    id: check.id,
    name: check.name,
    severity: check.severity,
    status: 'completed',
    reason:
      skipped.length > 0
        ? `${skipped.length} file(s) were not read: ${skipped.map((entry) => `${entry.file} (${entry.reason})`).join(', ')}`
        : undefined,
    findings,
    examined,
    skipped,
    undecided: 0,
    durationMs: Date.now() - startedAt,
  };
}
