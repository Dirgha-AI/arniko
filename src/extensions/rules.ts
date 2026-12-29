/**
 * Rule collections: several rules in one document, under a top-level `rules` key.
 *
 * A rule collection is a native document (`arniko.rules/1`). Each rule names its
 * identity, message, author-assigned severity, native languages and text
 * conditions. Pattern syntax this build does not read is refused with the key
 * named rather than converted into a text match. A collection is local: nothing
 * here fetches a rule from a registry or a URL.
 */

import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { Severity } from '../contract/types.js';
import { LANG_EXTENSIONS } from '../graph/languages.js';
import type { Lang } from '../graph/types.js';
import { RULES_DOCUMENT_VERSION, RULES_DOCUMENT_VERSIONS } from './compat.js';
import { canonicalizeRuleMetadata } from './metadata.js';
import type { CanonicalRuleMetadata } from './metadata.js';
import { resolveSeverity } from './severity.js';
import { captureDisplayProblems, CheckIdSchema, ExampleSchema, PathsSchema, TextConditionSchema } from './spec.js';
import type { CheckIssue, DeclarativeCheck, RuleCollection } from './types.js';

export interface RuleLanguage {
  /** The canonical name written in a rule's `languages` list. */
  name: string;
  /** The native language the name binds to. */
  lang: Lang;
  /** Other names accepted for the same native language. */
  aliases: readonly string[];
}

/** The native languages a rule collection may name, and the names each accepts. */
export const RULE_LANGUAGES: readonly RuleLanguage[] = [
  { name: 'python', lang: 'py', aliases: ['py', 'python3'] },
  { name: 'javascript', lang: 'js', aliases: ['js'] },
  { name: 'typescript', lang: 'ts', aliases: ['ts'] },
  { name: 'java', lang: 'java', aliases: [] },
  { name: 'go', lang: 'go', aliases: ['golang'] },
  { name: 'ruby', lang: 'rb', aliases: ['rb'] },
  { name: 'php', lang: 'php', aliases: [] },
  { name: 'kotlin', lang: 'kt', aliases: ['kt'] },
  { name: 'scala', lang: 'scala', aliases: [] },
  { name: 'c', lang: 'c', aliases: [] },
  { name: 'cpp', lang: 'cpp', aliases: ['c++'] },
  { name: 'csharp', lang: 'cs', aliases: ['c#', 'cs'] },
  { name: 'swift', lang: 'swift', aliases: [] },
  { name: 'rust', lang: 'rs', aliases: ['rs'] },
  { name: 'bash', lang: 'sh', aliases: ['sh'] },
  { name: 'lua', lang: 'lua', aliases: [] },
];

/** Names the wider rule ecosystem uses for languages this build has no native parser for. */
const UNSUPPORTED_LANGUAGES = new Set(
  'apex cairo circom clojure dart dockerfile docker elixir ex generic gosu hack html json jsonnet libsonnet julia lisp move_on_sui move_on_aptos ocaml promql proto protobuf proto3 python2 ql r scheme solidity sol terraform tf hcl vue xml yaml'.split(
    ' '
  )
);

/** Author-assigned severity spellings and the native severity each one maps to. */
export const AUTHOR_SEVERITY_SPELLINGS: ReadonlyArray<{ spelling: string; severity: Severity }> = [
  { spelling: 'CRITICAL', severity: 'critical' },
  { spelling: 'HIGH', severity: 'high' },
  { spelling: 'MEDIUM', severity: 'medium' },
  { spelling: 'LOW', severity: 'low' },
  { spelling: 'ERROR', severity: 'high' },
  { spelling: 'WARNING', severity: 'medium' },
  { spelling: 'INFO', severity: 'low' },
  { spelling: 'critical', severity: 'critical' },
  { spelling: 'high', severity: 'high' },
  { spelling: 'medium', severity: 'medium' },
  { spelling: 'low', severity: 'low' },
  { spelling: 'info', severity: 'info' },
];

const AUTHOR_SEVERITY = new Map(AUTHOR_SEVERITY_SPELLINGS.map(({ spelling, severity }) => [spelling, severity]));

/** The native severity an author-assigned spelling maps to, or null when it is not one of the accepted spellings. */
export function resolveAuthorSeverity(value: string): Severity | null {
  return AUTHOR_SEVERITY.get(value) ?? null;
}

const AUTHOR_SEVERITY_NAMES =
  'LOW, MEDIUM, HIGH or CRITICAL (ERROR, WARNING and INFO remain accepted for older rules; native lowercase critical, high, medium, low and info are also accepted)';

/** The language a name or alias resolves to, or null when this build does not read it. */
export function resolveRuleLanguage(name: string): RuleLanguage | null {
  return RULE_LANGUAGES.find((language) => language.name === name || language.aliases.includes(name)) ?? null;
}

/** The canonical name of a native language, for a reason a reader can act on. */
export function languageName(lang: Lang): string {
  return RULE_LANGUAGES.find((language) => language.lang === lang)?.name ?? lang;
}

function supportedNames(): string {
  return RULE_LANGUAGES.map((language) => language.name).join(', ');
}

const MATCH = 'a rule collection rule matches with the native text conditions under match.all or match.any';
const STRUCTURAL = `structural pattern syntax is not read by this build; ${MATCH}`;
const REGEX = `regular-expression pattern syntax is not read by this build; ${MATCH}`;
const METAVARIABLE = `metavariable constraints are not read by this build; ${MATCH}`;

/** Keys a rule collection rule does not read, and why, so the refusal names the boundary. */
const UNREAD_RULE_KEYS: Readonly<Record<string, string>> = Object.fromEntries([
  ...['pattern', 'patterns', 'pattern-either', 'pattern-not', 'pattern-inside', 'pattern-not-inside'].map((key) => [key, STRUCTURAL]),
  ...['pattern-regex', 'pattern-not-regex'].map((key) => [key, REGEX]),
  ...['metavariable-regex', 'metavariable-pattern', 'metavariable-comparison', 'metavariable-name'].map((key) => [
    key,
    METAVARIABLE,
  ]),
  ['mode', 'rule modes are not read by this build; a rule collection rule is a text-condition rule'],
  ['options', 'rule options are not read by this build'],
  ['fix', 'automatic fixes are not read by this build'],
  ['min-version', 'rule version gates are not read by this build'],
  ['max-version', 'rule version gates are not read by this build'],
  ['targets', 'a rule collection rule selects its files with languages; targets is a check document field'],
  ['rule', 'rule fields sit immediately below the `rules` key, not nested under a rule key'],
  ['check', 'rule fields sit immediately below the `rules` key, not nested under a check key'],
]);

const RuleSchema = z.strictObject({
  id: CheckIdSchema,
  message: z.string().min(1),
  // Undefined remains invalid unless metadata supplies both computed inputs.
  severity: z.string().optional(),
  languages: z.array(z.string().min(1)).min(1, 'a rule names at least one language in languages'),
  paths: PathsSchema.optional(),
  match: z.strictObject({
    all: z.array(TextConditionSchema).optional(),
    any: z.array(TextConditionSchema).optional(),
  }),
  description: z.string().min(1).optional(),
  remediation: z.string().min(1).optional(),
  cwe: z.string().regex(/^CWE-\d+$/, 'a CWE is written CWE-<number>').optional(),
  owasp: z.string().min(1).optional(),
  references: z.array(z.string().url()).optional(),
  metadata: z.unknown().optional(),
  examples: z.array(ExampleSchema).optional(),
});

const RuleCollectionSchema = z.strictObject({
  version: z.string().min(1),
  'min-version': z.string().optional(),
  'max-version': z.string().optional(),
  rules: z.array(RuleSchema).min(1, 'a rule collection holds at least one rule under rules'),
});

export type RuleCollectionOutcome =
  | { collection: RuleCollection; issues: CheckIssue[] }
  | { collection: null; issues: CheckIssue[] };

function issue(source: string, path: string, message: string): CheckIssue {
  return { source, path, message, severity: 'error' };
}

type RuleProblem = { path: Array<string | number>; message: string };

/** Problems with one rule's conditions and examples, in the shape the check document reports. */
function ruleProblems(rule: z.infer<typeof RuleSchema>): RuleProblem[] {
  const problems: RuleProblem[] = [];
  const conditions = [...(rule.match.all ?? []), ...(rule.match.any ?? [])];
  if (conditions.length === 0) problems.push({ path: ['match'], message: 'a rule needs at least one condition in match.all or match.any' });
  conditions.forEach((condition, index) => {
    const path = ['match', index < (rule.match.all?.length ?? 0) ? 'all' : 'any'];
    try {
      new RegExp(condition.pattern, condition.flags ?? '');
    } catch (error) {
      problems.push({ path: [...path, 'pattern'], message: `the pattern does not compile: ${error instanceof Error ? error.message : String(error)}` });
    }
  });
  for (const problem of captureDisplayProblems(rule.message, conditions)) {
    if (problem.condition === undefined) {
      problems.push({ path: ['message'], message: problem.message });
      continue;
    }
    const allLength = rule.match.all?.length ?? 0;
    const inAll = problem.condition < allLength;
    const position = inAll ? problem.condition : problem.condition - allLength;
    problems.push({
      path: ['match', inAll ? 'all' : 'any', position, 'captures'],
      message: problem.message,
    });
  }
  const names = new Set<string>();
  for (const example of rule.examples ?? []) {
    if (names.has(example.name)) problems.push({ path: ['examples'], message: `two examples are named '${example.name}'` });
    names.add(example.name);
    for (const expected of example.expect) {
      if (!(expected.file in example.files)) {
        problems.push({ path: ['examples', example.name, 'expect'], message: `the expected finding names '${expected.file}', which is not one of the example's files` });
      }
    }
    for (const file of Object.keys(example.files)) {
      if (file.startsWith('/') || file.split('/').includes('..')) {
        problems.push({ path: ['examples', example.name, 'files'], message: `'${file}' must be a relative path inside the fixture, with no '..'` });
      }
    }
  }
  return problems;
}

function toDeclarativeCheck(
  rule: z.infer<typeof RuleSchema>,
  severity: Severity,
  metadata: CanonicalRuleMetadata | undefined,
  description = rule.description
): DeclarativeCheck {
  const languages: Lang[] = [];
  for (const name of rule.languages) {
    const language = resolveRuleLanguage(name);
    if (language && !languages.includes(language.lang)) languages.push(language.lang);
  }
  const include = [...new Set(languages.flatMap((lang) => LANG_EXTENSIONS[lang].map((extension) => `**/*${extension}`)))];
  return {
    version: RULES_DOCUMENT_VERSION,
    id: rule.id,
    name: rule.message,
    severity,
    description: description ?? '',
    remediation: rule.remediation,
    cwe: rule.cwe,
    owasp: rule.owasp,
    references: rule.references,
    metadata,
    targets: { include },
    paths: rule.paths,
    match: rule.match,
    examples: rule.examples,
    languages,
  };
}

/**
 * Parses one rule collection document. Text is YAML or JSON, chosen by the file
 * name. Every problem is collected so `arniko check lint` can report them at once.
 */
export function parseRuleCollection(text: string, source: string): RuleCollectionOutcome {
  let raw: unknown;
  try {
    raw = /\.json$/i.test(source) ? JSON.parse(text) : parseYaml(text);
  } catch (error) {
    return { collection: null, issues: [issue(source, '(root)', `the document does not parse: ${error instanceof Error ? error.message : String(error)}`)] };
  }

  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { collection: null, issues: [issue(source, '(root)', 'the document must be a mapping')] };
  }

  const document = raw as Record<string, unknown>;
  const declared = document.version;
  if (declared === undefined) {
    return { collection: null, issues: [issue(source, 'version', `a rule collection states its version; this build reads ${RULES_DOCUMENT_VERSIONS.join(', ')}`)] };
  }
  if (!(RULES_DOCUMENT_VERSIONS as readonly unknown[]).includes(declared)) {
    return {
      collection: null,
      issues: [issue(source, 'version', `'${String(declared)}' is not a rule collection version this build reads; it reads ${RULES_DOCUMENT_VERSIONS.join(', ')}`)],
    };
  }

  const issues: CheckIssue[] = [];
  if (!('rules' in document)) {
    issues.push(issue(source, 'rules', 'a rule collection holds its rules under a top-level `rules` key'));
  } else if (!Array.isArray(document.rules)) {
    issues.push(issue(source, 'rules', 'the top-level `rules` key holds a list of rules'));
  } else if (document.rules.length === 0) {
    issues.push(issue(source, 'rules', 'a rule collection holds at least one rule under `rules`'));
  }

  const unreadPaths = new Set<string>();
  if (Array.isArray(document.rules)) {
    document.rules.forEach((rule, index) => {
      if (rule === null || typeof rule !== 'object' || Array.isArray(rule)) return;
      for (const key of Object.keys(rule as Record<string, unknown>)) {
        const reason = UNREAD_RULE_KEYS[key];
        if (!reason) continue;
        const path = `rules.${index}.${key}`;
        unreadPaths.add(path);
        issues.push(issue(source, path, `\`${key}\` is not read: ${reason}`));
      }
    });
  }

  const result = RuleCollectionSchema.safeParse(raw);
  if (!result.success) {
    for (const problem of result.error.issues) {
      const path = problem.path.map(String).join('.') || '(root)';
      if (unreadPaths.has(path)) continue;
      issues.push(issue(source, path, problem.message));
    }
    return { collection: null, issues };
  }

  const metadata = new Map<number, CanonicalRuleMetadata | undefined>();
  for (const [index, rule] of result.data.rules.entries()) {
    const canonical = canonicalizeRuleMetadata(rule.metadata);
    for (const problem of canonical.issues) issues.push(issue(source, `rules.${index}.${problem.path}`, problem.message));
    metadata.set(index, canonical.metadata);
  }
  if (issues.length > 0) return { collection: null, issues };

  const seen = new Map<string, number>();
  const rules: DeclarativeCheck[] = [];
  result.data.rules.forEach((rule, index) => {
    const previous = seen.get(rule.id);
    if (previous !== undefined) {
      issues.push(issue(source, `rules.${index}.id`, `'${rule.id}' is already declared at rules.${previous}`));
    } else {
      seen.set(rule.id, index);
    }

    const resolved = resolveSeverity(
      { severity: rule.severity, description: rule.description, metadata: metadata.get(index) },
      `rules.${index}`,
      resolveAuthorSeverity(rule.severity ?? ''),
      `severity '${String(rule.severity)}' is not an author-assigned severity or 'computed'; use ${AUTHOR_SEVERITY_NAMES}`
    );
    if (!resolved.ok) issues.push(issue(source, resolved.path, resolved.message));

    const langs = new Map<Lang, string>();
    rule.languages.forEach((name, position) => {
      const language = resolveRuleLanguage(name);
      if (!language) {
        const message = UNSUPPORTED_LANGUAGES.has(name)
          ? `language '${name}' is not supported by this build's native parsers; a rule collection rule reads one of: ${supportedNames()}`
          : `unknown language '${name}'; a rule collection rule reads one of: ${supportedNames()}`;
        issues.push(issue(source, `rules.${index}.languages.${position}`, message));
        return;
      }
      const earlier = langs.get(language.lang);
      if (earlier !== undefined) {
        issues.push(issue(source, `rules.${index}.languages.${position}`, `language '${name}' is named twice (as '${earlier}')`));
        return;
      }
      langs.set(language.lang, name);
    });

    for (const problem of ruleProblems(rule)) {
      issues.push(issue(source, [`rules.${index}`, ...problem.path].join('.'), problem.message));
    }
    if (resolved.ok) rules.push(toDeclarativeCheck(rule, resolved.severity, metadata.get(index), resolved.description));
  });

  if (issues.length > 0) return { collection: null, issues };
  return {
    collection: {
      version: result.data.version,
      source,
      'min-version': result.data['min-version'],
      'max-version': result.data['max-version'],
      rules,
    },
    issues: [],
  };
}
