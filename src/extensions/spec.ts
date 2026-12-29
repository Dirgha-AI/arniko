/**
 * Reading and validating a check document.
 *
 * Validation is strict on purpose. An unknown key is an error, not something
 * ignored, because a misspelt `severty` that is silently dropped produces a check
 * that runs, finds nothing, and looks like a clean tree. For the same reason an
 * unsupported `version` is refused with the version named, and a regular
 * expression that does not compile fails at load rather than matching nothing.
 */

import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { CHECK_DOCUMENT_VERSION, CHECK_DOCUMENT_VERSIONS } from './compat.js';
import { compileGlob } from './glob.js';
import type { CheckIssue, DeclarativeCheck, PluginDefinition } from './types.js';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);
const ConfidenceSchema = z.enum(['low', 'medium', 'high']);
const GlobSchema = z.string().min(1);

export const TextConditionSchema = z.strictObject({
  kind: z.literal('text'),
  pattern: z.string().min(1),
  flags: z
    .string()
    .regex(/^[imsug]*$/, 'flags may only contain i, m, s, u and g')
    .optional(),
  captures: z.boolean().optional(),
  multiline: z.boolean().optional(),
});

const ConditionSchema = TextConditionSchema;

export interface CaptureProblem {
  /** Index in the flattened all-then-any condition list; absent for a title reference. */
  condition?: number;
  message: string;
}

/** Named capture groups a pattern declares, read without compiling it. */
function declaredGroups(pattern: string): string[] {
  const names: string[] = [];
  let inClass = false;
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === '\\') {
      index += 1;
      continue;
    }
    if (inClass) {
      if (char === ']') inClass = false;
      continue;
    }
    if (char === '[') {
      inClass = true;
      continue;
    }
    if (char === '(' && pattern[index + 1] === '?' && pattern[index + 2] === '<') {
      const next = pattern[index + 3];
      if (next === '=' || next === '!') continue;
      const end = pattern.indexOf('>', index + 3);
      if (end > index + 3) names.push(pattern.slice(index + 3, end));
    }
  }
  return names;
}

/**
 * Load-time checks for display-bound capture rendering: a capture-enabled
 * condition must declare a named group, and every $NAME in the title must be
 * bound by a capture-enabled condition. `$$` stays a literal dollar.
 */
export function captureDisplayProblems(
  title: string,
  conditions: readonly { pattern: string; flags?: string; captures?: boolean }[]
): CaptureProblem[] {
  const problems: CaptureProblem[] = [];
  if (!conditions.some((condition) => condition.captures === true)) return problems;
  const bound = new Set<string>();
  conditions.forEach((condition, index) => {
    if (condition.captures !== true) return;
    const groups = declaredGroups(condition.pattern);
    if (groups.length === 0) {
      problems.push({
        condition: index,
        message: 'captures is true, but the pattern declares no named capture group; write (?<NAME>...)',
      });
    }
    for (const name of groups) bound.add(name);
  });
  for (const match of title.matchAll(/\$\$|\$[$_A-Za-z][$_0-9A-Za-z]*/g)) {
    const reference = match[0];
    if (reference === '$$') continue;
    const name = reference.slice(1);
    if (!bound.has(name)) {
      problems.push({
        message: `${reference} is not a named capture in a condition with captures: true; add (?<${name}>...) to a capture-enabled condition or write $$ for a literal dollar`,
      });
    }
  }
  return problems;
}

/**
 * `paths`: the per-check path scope, beside `targets`.
 *
 * `targets` names the files a check reads; `paths` narrows that set for this
 * check alone, the way a rule's own include/exclude filters do. A file must
 * match `targets.include` and, when `paths.include` is given, `paths.include`
 * too; `paths.exclude` removes files from the set. At least one of the two is
 * required, and a glob that does not compile fails at load.
 */
export const PathsSchema = z
  .strictObject({
    include: z.array(GlobSchema).min(1).optional(),
    exclude: z.array(GlobSchema).optional(),
  })
  .superRefine((paths, ctx) => {
    if ((paths.include?.length ?? 0) === 0 && (paths.exclude?.length ?? 0) === 0) {
      ctx.addIssue({ code: 'custom', path: [], message: 'paths needs include or exclude' });
    }
    for (const [key, globs] of [
      ['include', paths.include],
      ['exclude', paths.exclude],
    ] as const) {
      for (const glob of globs ?? []) {
        try {
          compileGlob(glob);
        } catch (error) {
          ctx.addIssue({
            code: 'custom',
            path: [key],
            message: `the glob '${glob}' does not compile: ${error instanceof Error ? error.message : String(error)}`,
          });
        }
      }
    }
  });

const ExpectedFindingSchema = z.strictObject({
  file: z.string().min(1),
  line: z.number().int().positive().optional(),
});

export const ExampleSchema = z.strictObject({
  name: z.string().min(1),
  files: z.record(z.string(), z.string()),
  expect: z.array(ExpectedFindingSchema),
});

export const CheckIdSchema = z
  .string()
  .min(3)
  .max(120)
  .regex(/^[a-z0-9][a-z0-9._/-]*$/, 'an id is lowercase, starts with a letter or digit, and may contain . _ / -');

const CheckDocumentSchema = z
  .strictObject({
    version: z.string().min(1),
    id: CheckIdSchema,
    name: z.string().min(1).max(200),
    severity: SeveritySchema,
    confidence: ConfidenceSchema.optional(),
    description: z.string().min(1),
    remediation: z.string().min(1).optional(),
    cwe: z.string().regex(/^CWE-\d+$/, 'a CWE is written CWE-<number>').optional(),
    owasp: z.string().min(1).optional(),
    references: z.array(z.string().url()).optional(),
    metadata: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
    targets: z.strictObject({
      include: z.array(GlobSchema).min(1),
      exclude: z.array(GlobSchema).optional(),
    }),
    paths: PathsSchema.optional(),
    match: z.strictObject({
      all: z.array(ConditionSchema).optional(),
      any: z.array(ConditionSchema).optional(),
    }),
    examples: z.array(ExampleSchema).optional(),
  })
  .superRefine((check, ctx) => {
    if (!(CHECK_DOCUMENT_VERSIONS as readonly string[]).includes(check.version)) {
      ctx.addIssue({
        code: 'custom',
        path: ['version'],
        message: `'${check.version}' is not a check document version this build reads; it reads ${CHECK_DOCUMENT_VERSIONS.join(', ')}`,
      });
    }

    const conditions = [...(check.match.all ?? []), ...(check.match.any ?? [])];
    if (conditions.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['match'],
        message: 'a check needs at least one condition in match.all or match.any',
      });
    }

    conditions.forEach((condition, index) => {
      const path = ['match', index < (check.match.all?.length ?? 0) ? 'all' : 'any'];
      try {
        new RegExp(condition.pattern, condition.flags ?? '');
      } catch (error) {
        ctx.addIssue({
          code: 'custom',
          path: [...path, 'pattern'],
          message: `the pattern does not compile: ${error instanceof Error ? error.message : String(error)}`,
        });
      }
    });

    for (const problem of captureDisplayProblems(check.name, conditions)) {
      if (problem.condition === undefined) {
        ctx.addIssue({ code: 'custom', path: ['name'], message: problem.message });
      } else {
        const allLength = check.match.all?.length ?? 0;
        const inAll = problem.condition < allLength;
        ctx.addIssue({
          code: 'custom',
          path: ['match', inAll ? 'all' : 'any', inAll ? problem.condition : problem.condition - allLength, 'captures'],
          message: problem.message,
        });
      }
    }

    const names = new Set<string>();
    for (const example of check.examples ?? []) {
      if (names.has(example.name)) {
        ctx.addIssue({
          code: 'custom',
          path: ['examples'],
          message: `two examples are named '${example.name}'`,
        });
      }
      names.add(example.name);
      for (const expected of example.expect) {
        if (!(expected.file in example.files)) {
          ctx.addIssue({
            code: 'custom',
            path: ['examples', example.name, 'expect'],
            message: `the expected finding names '${expected.file}', which is not one of the example's files`,
          });
        }
      }
      for (const file of Object.keys(example.files)) {
        if (file.startsWith('/') || file.split('/').includes('..')) {
          ctx.addIssue({
            code: 'custom',
            path: ['examples', example.name, 'files'],
            message: `'${file}' must be a relative path inside the fixture, with no '..'`,
          });
        }
      }
    }
  });

export type ParseOutcome = { check: DeclarativeCheck; issues: CheckIssue[] } | { check: null; issues: CheckIssue[] };

function zodIssues(source: string, error: z.ZodError): CheckIssue[] {
  return error.issues.map((issue) => ({
    source,
    path: issue.path.map(String).join('.') || '(root)',
    message: issue.message,
    severity: 'error' as const,
  }));
}

/** Parses the text of one check document. Text is YAML or JSON, chosen by the file name. */
export function parseCheckDocument(text: string, source: string): ParseOutcome {
  let raw: unknown;
  try {
    raw = /\.json$/i.test(source) ? JSON.parse(text) : parseYaml(text);
  } catch (error) {
    return {
      check: null,
      issues: [
        {
          source,
          path: '(root)',
          message: `the document does not parse: ${error instanceof Error ? error.message : String(error)}`,
          severity: 'error',
        },
      ],
    };
  }

  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      check: null,
      issues: [{ source, path: '(root)', message: 'the document must be a mapping', severity: 'error' }],
    };
  }

  const declared = (raw as { version?: unknown }).version;
  if (declared === undefined) {
    return {
      check: null,
      issues: [
        {
          source,
          path: 'version',
          message: `a check documents states its version; this build reads ${CHECK_DOCUMENT_VERSIONS.join(', ')}`,
          severity: 'error',
        },
      ],
    };
  }
  if (!(CHECK_DOCUMENT_VERSIONS as readonly unknown[]).includes(declared)) {
    return {
      check: null,
      issues: [
        {
          source,
          path: 'version',
          message: `'${String(declared)}' is not a check document version this build reads; it reads ${CHECK_DOCUMENT_VERSIONS.join(
            ', '
          )}`,
          severity: 'error',
        },
      ],
    };
  }

  const result = CheckDocumentSchema.safeParse(raw);
  if (!result.success) return { check: null, issues: zodIssues(source, result.error) };

  const check = {
    ...result.data,
    version: result.data.version || CHECK_DOCUMENT_VERSION,
  } as DeclarativeCheck;
  return { check, issues: [] };
}

const PluginShapeSchema = z.strictObject({
  id: z.string().min(3).max(120),
  name: z.string().min(1).max(200),
  severity: SeveritySchema,
  confidence: ConfidenceSchema.optional(),
  sdk: z.string().min(1),
  description: z.string().min(1).optional(),
  remediation: z.string().min(1).optional(),
  cwe: z.string().optional(),
  owasp: z.string().optional(),
  run: z.custom<PluginDefinition['run']>((value) => typeof value === 'function', 'run must be a function'),
  examples: z.array(ExampleSchema).optional(),
});

/** Validates the object a plugin module exported, without running it. */
export function validatePlugin(exported: unknown, source: string): { plugin: PluginDefinition | null; issues: CheckIssue[] } {
  if (exported === null || typeof exported !== 'object') {
    return {
      plugin: null,
      issues: [{ source, path: '(default export)', message: 'a plugin default-exports a check object', severity: 'error' }],
    };
  }
  const result = PluginShapeSchema.safeParse(exported);
  if (!result.success) return { plugin: null, issues: zodIssues(source, result.error) };
  return { plugin: result.data as PluginDefinition, issues: [] };
}
