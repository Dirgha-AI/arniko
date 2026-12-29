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
import type { FailureKind, Severity } from '../contract/types.js';
import { getParser, hasErrorDeep, langOf, type TsParser } from '../graph/languages.js';
import type { Lang } from '../graph/types.js';
import type { ScanFinding } from '../types/index.js';
import { BinaryFileError, UnreadableFileError, type FileSet } from './files.js';
import { compileGlobs, matchesAny } from './glob.js';
import { languageName } from './rules.js';
import type { CheckOutcome, CheckStatus, DeclarativeCheck, MemberOutcome, TextCondition } from './types.js';

const MAX_EVIDENCE = 200;

export interface EngineOptions {
  /** Loads the native parser for a language. Injectable so a parser failure can be tested. */
  parserFor?: (lang: Lang) => Promise<TsParser>;
}

export interface TextPattern {
  /** Owns the finding title at this boundary; a later mutation cannot change it. */
  readonly message: string;
  readonly metavariables?: Readonly<Record<string, string>>;
}

export interface Hit {
  /** Absent when the format carries no positions, which text always does. */
  line?: number;
  evidence: string;
  /** Native capture-enabled text hits carry a bounded display pattern. */
  data?: { type: 'text'; pattern: TextPattern };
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

function capturedText(match: RegExpExecArray, message: string): TextPattern {
  const metavariables = Object.create(null) as Record<string, string>;
  for (const [name, value] of Object.entries(match.groups ?? {})) {
    if (value === undefined) {
      throw new Error(`named capture $${name} did not participate; its source span is unknown`);
    }
    metavariables[name] = value;
  }
  if (Object.keys(metavariables).length === 0) {
    throw new Error('capture display is enabled, but the expression has no participating named captures');
  }
  return { message, metavariables };
}

function captureFailure(file: string, error: unknown): string {
  return `${file}: native capture display failed: ${error instanceof Error ? error.message : String(error)}`;
}

function textHit(content: string, condition: TextCondition, message: string): Hit | null {
  let pattern: RegExp;
  try {
    pattern = new RegExp(condition.pattern, (condition.flags ?? '').replace(/g/g, ''));
  } catch {
    // Validation compiles every pattern at load. A pattern that fails here was
    // edited after validation, and refusing beats matching nothing.
    throw new Error(`the pattern '${condition.pattern}' does not compile`);
  }

  const display = (match: RegExpExecArray): Pick<Hit, 'data'> =>
    condition.captures === true ? { data: { type: 'text', pattern: capturedText(match, message) } } : {};
  if (condition.multiline) {
    const match = pattern.exec(content);
    if (!match || typeof match.index !== 'number') return null;
    return {
      line: lineOfOffset(content, match.index),
      evidence: redactExcerpt(truncate(match[0])),
      ...display(match),
    };
  }

  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    const match = pattern.exec(line);
    if (match) {
      return { line: index + 1, evidence: redactExcerpt(truncate(line)), ...display(match) };
    }
  }
  return null;
}

/** Renders whole ASCII $NAME references; callback values are literal, redacted and bounded. */
function renderTextPattern(pattern: TextPattern): string {
  return redactExcerpt(
    truncate(
      pattern.message.replace(/\$\$|\$[$_A-Za-z][$_0-9A-Za-z]*/g, (reference) => {
        if (reference === '$$') return '$';
        const name = reference.slice(1);
        const bound = pattern.metavariables !== undefined && Object.hasOwn(pattern.metavariables, name);
        const value = bound ? pattern.metavariables?.[name] : undefined;
        if (value === undefined) {
          throw new Error(`${reference} is not a named capture; refusing to substitute an empty string`);
        }
        return value;
      })
    )
  );
}

/** Builds the finding a check reports at one place. */
export function buildFinding(source: FindingSource, file: string, hit: Hit): ScanFinding {
  return {
    id: randomUUID(),
    tool: 'custom',
    severity: source.severity,
    title: hit.data?.type === 'text' ? renderTextPattern(hit.data.pattern) : source.name,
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

interface LanguageRun {
  status: CheckStatus;
  reason?: string;
  failureKind?: FailureKind;
  examined: number;
  findings: ScanFinding[];
  skipped: Array<{ file: string; reason: string }>;
}

/** Runs one language member of a rule collection rule over the files of that language. */
async function evaluateLanguage(
  check: DeclarativeCheck,
  files: FileSet,
  lang: Lang,
  parser: TsParser,
  candidates: readonly string[],
  conditions: readonly TextCondition[],
  all: readonly TextCondition[],
  any: readonly TextCondition[]
): Promise<LanguageRun> {
  const findings: ScanFinding[] = [];
  const skipped: Array<{ file: string; reason: string }> = [];
  let examined = 0;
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
        return { status: 'failed', reason: error.message, failureKind: 'internal', examined, findings, skipped };
      }
      throw error;
    }
    const tree = parser.parse(content);
    if (hasErrorDeep(tree.rootNode)) {
      return {
        status: 'failed',
        reason: `${file} does not parse as ${languageName(lang)}`,
        failureKind: 'parse_error',
        examined,
        findings,
        skipped,
      };
    }
    examined += 1;
    try {
      const hits = conditions.map((condition) => textHit(content, condition, check.name));
      const allHit = all.every((_, index) => hits[index] !== null);
      const anyHit = any.length === 0 || any.some((_, index) => hits[all.length + index] !== null);
      if (!allHit || !anyHit) continue;
      const trigger =
        hits.find((hit): hit is Hit => hit !== null && hit.data?.type === 'text') ??
        hits.find((hit): hit is Hit => hit !== null);
      if (trigger) findings.push(buildFinding(check, file, trigger));
    } catch (error) {
      if (conditions.some((condition) => condition.captures === true)) {
        return {
          status: 'failed',
          reason: captureFailure(file, error),
          failureKind: 'internal',
          examined,
          findings,
          skipped,
        };
      }
      throw error;
    }
  }
  if (examined === 0) {
    return {
      status: 'skipped',
      reason:
        skipped.length > 0
          ? `every matched file was skipped (${skipped.map((entry) => entry.file).join(', ')})`
          : 'no file matched the check',
      examined,
      findings,
      skipped,
    };
  }
  return {
    status: 'completed',
    reason:
      skipped.length > 0
        ? `${skipped.length} file(s) were not read: ${skipped.map((entry) => `${entry.file} (${entry.reason})`).join(', ')}`
        : undefined,
    examined,
    findings,
    skipped,
  };
}

function sortFindings(findings: ScanFinding[]): ScanFinding[] {
  return findings.sort(
    (a, b) =>
      (a.location?.file ?? '').localeCompare(b.location?.file ?? '') ||
      (a.location?.line ?? 0) - (b.location?.line ?? 0)
  );
}

/**
 * Runs one declarative check.
 *
 * Conditions combine per file: every condition in `match.all` and at least one in
 * `match.any` must hit that same file, so a check naming two patterns reports a
 * file only where both hold. A rule collection rule that names several languages
 * dispatches each language member separately and records one receipt entry per
 * member, so a member that failed or had nothing to read is never hidden behind
 * another member's answer.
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

  if (declaredLanguages) {
    const parserFor = options.parserFor ?? getParser;
    let listing: string[];
    try {
      const pathsExclude = compileGlobs(check.paths?.exclude ?? []);
      const pathsInclude = check.paths?.include ? compileGlobs(check.paths.include) : null;
      listing = (await files.list()).filter(
        (file) => !matchesAny(file, pathsExclude) && (pathsInclude === null || matchesAny(file, pathsInclude))
      );
    } catch (error) {
      return {
        ...outcome(check, 'failed', error instanceof Error ? error.message : String(error), startedAt),
        failureKind: 'internal',
      };
    }
    if (conditions.length === 0) {
      return { ...outcome(check, 'failed', 'the check has no conditions', startedAt), failureKind: 'internal' };
    }

    const several = declaredLanguages.length > 1;
    const members: MemberOutcome[] = [];
    const findings: ScanFinding[] = [];
    const skipped: Array<{ file: string; reason: string }> = [];
    let examined = 0;
    let failure: { reason: string; failureKind: FailureKind } | null = null;

    const pathScope = [
      check.paths?.include ? `paths.include (${check.paths.include.join(', ')})` : null,
      check.paths?.exclude ? `paths.exclude (${check.paths.exclude.join(', ')})` : null,
    ]
      .filter((scope): scope is string => scope !== null)
      .join(' and ');

    for (const lang of declaredLanguages) {
      const name = languageName(lang);
      let parser: TsParser;
      try {
        parser = await parserFor(lang);
      } catch (error) {
        const reason = `the native parser for ${name} could not be loaded: ${
          error instanceof Error ? error.message : String(error)
        }`;
        members.push({ language: name, status: 'failed', reason, examined: { files: 0 }, findings: 0 });
        failure ??= { reason: several ? `${name}: ${reason}` : reason, failureKind: 'internal' };
        continue;
      }

      const candidates = listing.filter((file) => langOf(file) === lang).sort();
      if (candidates.length === 0) {
        members.push({
          language: name,
          status: 'skipped',
          reason: pathScope
            ? `no file matched declared language (${name}) within ${pathScope}`
            : `no file in the target is one of the declared languages (${name})`,
          examined: { files: 0 },
          findings: 0,
        });
        continue;
      }

      const run = await evaluateLanguage(check, files, lang, parser, candidates, conditions, all, any);
      members.push({
        language: name,
        status: run.status,
        reason: run.reason,
        examined: { files: run.examined },
        findings: run.findings.length,
      });
      examined += run.examined;
      skipped.push(...run.skipped);
      findings.push(...run.findings);
      if (run.status === 'failed') {
        const reason = run.reason ?? 'failed without a reason';
        failure ??= { reason: several ? `${name}: ${reason}` : reason, failureKind: run.failureKind ?? 'internal' };
      }
    }

    const receipt = several ? { members } : {};
    if (failure) {
      return {
        ...outcome(check, 'failed', failure.reason, startedAt),
        failureKind: failure.failureKind,
        findings: sortFindings(findings),
        examined: { files: examined, documents: 0 },
        skipped,
        ...receipt,
      };
    }

    const completed = members.filter((member) => member.status === 'completed');
    const reasons = members
      .filter((member) => member.reason !== undefined)
      .map((member) => (several ? `${member.language}: ${member.reason}` : (member.reason as string)));
    if (completed.length === 0) {
      return {
        ...outcome(check, 'skipped', reasons.join('; ') || 'no check ran', startedAt),
        examined: { files: examined, documents: 0 },
        skipped,
        ...receipt,
      };
    }
    return {
      id: check.id,
      name: check.name,
      severity: check.severity,
      status: 'completed',
      reason: reasons.length > 0 ? reasons.join('; ') : undefined,
      findings: sortFindings(findings),
      examined: { files: examined, documents: 0 },
      skipped,
      undecided: 0,
      durationMs: Date.now() - startedAt,
      ...receipt,
    };
  }

  let candidates: string[];
  try {
    // `paths` narrows the check's own file set: a file must match targets.include
    // and, when paths.include is given, paths.include too. paths.exclude removes
    // files from the set. Both are per check, unlike the CLI's target-wide filters.
    const pathsExclude = check.paths?.exclude ?? [];
    candidates = await files.match([...check.targets.include], [...(check.targets.exclude ?? []), ...pathsExclude]);
    if (check.paths?.include) {
      const allowed = new Set(await files.match([...check.paths.include], []));
      candidates = candidates.filter((file) => allowed.has(file));
    }
  } catch (error) {
    return {
      ...outcome(check, 'failed', error instanceof Error ? error.message : String(error), startedAt),
      failureKind: 'internal',
    };
  }

  if (candidates.length === 0) {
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
    examined.files += 1;

    try {
      const hits = conditions.map((condition) => textHit(content, condition, check.name));
      const allHit = all.every((_, index) => hits[index] !== null);
      const anyHit = any.length === 0 || any.some((_, index) => hits[all.length + index] !== null);
      if (!allHit || !anyHit) continue;
      const trigger =
        hits.find((hit): hit is Hit => hit !== null && hit.data?.type === 'text') ??
        hits.find((hit): hit is Hit => hit !== null);
      if (trigger) findings.push(buildFinding(check, file, trigger));
    } catch (error) {
      if (conditions.some((condition) => condition.captures === true)) {
        return {
          ...outcome(check, 'failed', captureFailure(file, error), startedAt),
          failureKind: 'internal',
          examined,
          skipped,
        };
      }
      throw error;
    }
  }

  sortFindings(findings);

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
