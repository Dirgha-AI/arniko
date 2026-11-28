/**
 * Infrastructure checks written by a customer, in the format the shipped pack
 * already uses.
 *
 * This module adds no vocabulary. `src/iac` owns the check language — `cond_type`,
 * the operators, AND/OR/NOT trees, and the `unknown` answer for an unresolved
 * expression — and this file loads a customer's file with the same schema and
 * runs it with the same engine. A second parser for infrastructure checks would
 * be a second set of rules about what a missing attribute means.
 *
 * What it adds is the two things a third party needs: fixtures to prove a check
 * fires, and an outcome that says which state the check reached.
 */

import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { PackSchema } from '../iac/checks.js';
import { scanIac } from '../iac/scan.js';
import type { CheckDefinition } from '../iac/policy.js';
import type { CheckResult } from '../iac/types.js';
import type { CheckIssue, CheckOutcome, ExpectedFinding } from './types.js';
import { buildFinding } from './engine.js';

/** One infrastructure check's fixture, keyed by the check it proves. */
const IacExampleSchema = z.strictObject({
  check: z.string().min(3),
  name: z.string().min(1),
  files: z.record(z.string(), z.string()),
  expect: z.array(
    z.strictObject({
      file: z.string().min(1),
      line: z.number().int().positive().optional(),
    })
  ),
});

const IacFileSchema = z.strictObject({
  checks: PackSchema.shape.checks,
  examples: z.array(IacExampleSchema).optional(),
});

export interface IacExample {
  check: string;
  name: string;
  files: Readonly<Record<string, string>>;
  expect: readonly ExpectedFinding[];
}

export interface IacPackFile {
  source: string;
  checks: CheckDefinition[];
  examples: IacExample[];
}

export type IacFileOutcome = { file: IacPackFile | null; issues: CheckIssue[] };

/**
 * Parses one infrastructure pack file.
 *
 * `examples` sits beside `checks` because a fixture belongs to the check it
 * proves. The checks themselves are read with `src/iac`'s schema, so a misspelt
 * operator fails here exactly as it would in the shipped pack.
 */
export function loadIacFile(text: string, source: string): IacFileOutcome {
  let raw: unknown;
  try {
    raw = parseYaml(text);
  } catch (error) {
    return {
      file: null,
      issues: [
        {
          source,
          path: '(root)',
          message: `the pack does not parse: ${error instanceof Error ? error.message : String(error)}`,
          severity: 'error',
        },
      ],
    };
  }

  const result = IacFileSchema.safeParse(raw);
  if (!result.success) {
    return {
      file: null,
      issues: result.error.issues.map((issue) => ({
        source,
        path: issue.path.map(String).join('.') || '(root)',
        message: issue.message,
        severity: 'error' as const,
      })),
    };
  }

  const examples = result.data.examples ?? [];
  const issues: CheckIssue[] = [];
  for (const example of examples) {
    if (!result.data.checks.some((check) => check.id === example.check)) {
      issues.push({
        source,
        path: `examples.${example.name}`,
        message: `the example names '${example.check}', which this file does not declare`,
        severity: 'error',
      });
    }
    for (const expected of example.expect) {
      if (!(expected.file in example.files)) {
        issues.push({
          source,
          path: `examples.${example.name}.expect`,
          message: `the expected finding names '${expected.file}', which is not one of the example's files`,
          severity: 'error',
        });
      }
    }
  }

  if (issues.length > 0) return { file: null, issues };
  return { file: { source, checks: result.data.checks, examples }, issues: [] };
}

function describeUnknown(result: CheckResult): string {
  return result.reason ?? `${result.checkId} could not decide on ${result.resource?.address ?? 'a resource'}`;
}

/**
 * Runs one customer pack over a target.
 *
 * The status comes from the engine's own answers. A check that failed somewhere is
 * `completed` with those findings. A check whose every decision was `unknown` is
 * `skipped` with the reason, because an undecided check is not a passing one. A
 * tree with no source file the pack could read is `skipped`, never clean.
 */
export function runIacPack(file: IacPackFile, target: string): CheckOutcome[] {
  const startedAt = Date.now();
  const scan = scanIac({ target, checks: { checks: file.checks, files: [file.source] }, probes: [] });
  const examined = { files: scan.graph.sources.length, documents: scan.counts.resources };
  const skippedFiles = scan.graph.unreadable.map((entry) => ({ file: entry.path, reason: entry.reason }));

  const byCheck = new Map<string, CheckResult[]>();
  for (const result of scan.results) {
    const list = byCheck.get(result.checkId) ?? [];
    list.push(result);
    byCheck.set(result.checkId, list);
  }

  return file.checks.map((check): CheckOutcome => {
    const results = byCheck.get(check.id) ?? [];
    const base = {
      id: check.id,
      name: check.name,
      severity: check.severity,
      examined,
      skipped: skippedFiles,
      undecided: results.filter((result) => result.status === 'unknown').length,
      durationMs: Date.now() - startedAt,
    };

    if (examined.files === 0) {
      return {
        ...base,
        status: 'skipped',
        reason:
          skippedFiles.length > 0
            ? `every candidate file could not be read: ${skippedFiles.map((entry) => entry.file).join(', ')}`
            : `no file in the target is infrastructure this pack can read (${check.framework})`,
        findings: [],
      };
    }

    const findings = results
      .filter((result) => result.status === 'failed' && result.resource)
      .map((result) =>
        buildFinding(
          { ...check, description: result.guideline ?? result.reason ?? check.name },
          result.resource?.file ?? '',
          {
            line: result.resource?.line,
            evidence: `${result.resource?.address ?? ''} ${result.evaluatedKeys.join(', ')}`.trim(),
          }
        )
      );

    if (findings.length > 0) return { ...base, status: 'completed', findings };

    const undecided = results.filter((result) => result.status === 'unknown');
    if (results.length > 0 && undecided.length === results.length) {
      return {
        ...base,
        status: 'skipped',
        reason: `every decision this check could make was unresolved: ${describeUnknown(undecided[0]!)}`,
        findings: [],
      };
    }
    if (results.length === 0) {
      return {
        ...base,
        status: 'skipped',
        reason: `no ${check.framework} resource in the target matched this check's resource types (${check.resource_types.join(', ')})`,
        findings: [],
      };
    }
    return {
      ...base,
      status: 'completed',
      reason: undecided.length > 0 ? `${undecided.length} resource(s) were unresolved and are not counted as passed` : undefined,
      findings: [],
    };
  });
}
