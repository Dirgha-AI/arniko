/**
 * The conformance harness: `arniko check test`.
 *
 * A check proves itself by naming a vulnerable fixture and a clean one, and the
 * harness fails unless it reports the first and stays quiet on the second. Three
 * rules make that a real test rather than a formality:
 *
 * 1. A check with no vulnerable example is not proven to detect anything, and a
 *    check with no clean example is not proven to stay quiet. Both are required.
 * 2. A clean example must be answered from files that were actually read. A check
 *    that reports nothing over an empty read has not looked.
 * 3. A check that fails, skips or crashes fails the example. A broken check is
 *    never mistaken for a passing one.
 *
 * The third rule is what catches the defect this repository keeps finding: a tool
 * that could not run looking exactly like one that ran and found nothing.
 */

import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runIacPack, type IacExample, type IacPackFile } from './iac.js';
import { aggregate, runCheckSet, type CheckSet } from './runner.js';
import type { CheckExample, CheckIssue, CheckRun, DeclarativeCheck, PluginDefinition } from './types.js';

export interface ExampleResult {
  check: string;
  example: string;
  kind: 'vulnerable' | 'clean';
  ok: boolean;
  problems: string[];
  findings: Array<{ file: string; line?: number }>;
}

export interface ConformanceResult {
  check: string;
  source: string;
  ok: boolean;
  problems: string[];
}

export interface HarnessReport {
  examples: ExampleResult[];
  conformance: ConformanceResult[];
  issues: CheckIssue[];
  failures: number;
  passed: boolean;
}

function exampleKind(example: CheckExample | IacExample): 'vulnerable' | 'clean' {
  return example.expect.length > 0 ? 'vulnerable' : 'clean';
}

async function writeFixture(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'arniko-check-'));
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, content, 'utf8');
  }
  return directory;
}

function describe(findings: ReadonlyArray<{ file: string; line?: number }>): string {
  if (findings.length === 0) return 'nothing';
  return findings.map((finding) => `${finding.file}:${finding.line ?? '?'}`).join(', ');
}

interface ExampleCase {
  check: string;
  example: CheckExample | IacExample;
  /** Builds the run over a fixture directory and returns its outcomes. */
  run(directory: string): Promise<CheckRun>;
}

async function runExample(testCase: ExampleCase): Promise<ExampleResult> {
  const { check, example } = testCase;
  const kind = exampleKind(example);
  const directory = await writeFixture(example.files);
  const problems: string[] = [];
  let findings: Array<{ file: string; line?: number }> = [];

  try {
    const run = await testCase.run(directory);

    if (run.status !== 'completed') {
      problems.push(
        `${kind} example '${example.name}' did not complete: ${run.status}${run.reason ? ` (${run.reason})` : ''}`
      );
    }

    findings = run.findings.map((finding) => ({
      file: finding.location?.file ?? '',
      line: finding.location?.line,
    }));

    const unmatched = [...findings];
    for (const expected of example.expect) {
      const index = unmatched.findIndex(
        (actual) => actual.file === expected.file && (expected.line === undefined || actual.line === expected.line)
      );
      if (index < 0) {
        problems.push(
          `expected a finding at ${expected.file}${expected.line === undefined ? '' : `:${expected.line}`}, and the check reported ${describe(findings)}`
        );
      } else {
        unmatched.splice(index, 1);
      }
    }
    for (const extra of unmatched) {
      problems.push(`the check reported ${extra.file}:${extra.line ?? '?'}, which the example does not expect`);
    }

    if (kind === 'clean' && run.status === 'completed') {
      if (run.examined.files === 0) {
        problems.push('the clean answer came from reading no file, so the check did not look');
      }
      const gaps = run.checks.flatMap((outcome) => outcome.skipped.map((entry) => `${entry.file} (${entry.reason})`));
      if (gaps.length > 0) {
        problems.push(`the clean answer left files unread: ${gaps.join(', ')}`);
      }
      const undecided = run.checks.reduce((total, outcome) => total + (outcome.undecided ?? 0), 0);
      if (undecided > 0) {
        problems.push(`${undecided} decision(s) were unresolved, so the example was not fully read`);
      }
    }
  } catch (error) {
    problems.push(`the harness could not run the example: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }

  return { check, example: example.name, kind, ok: problems.length === 0, problems, findings };
}

function conformanceFor(
  check: { id: string },
  examples: ReadonlyArray<CheckExample | IacExample>,
  source: string
): ConformanceResult {
  const problems: string[] = [];
  if (examples.length === 0) {
    problems.push('no examples: a check without a fixture is not proven to detect anything');
  } else {
    if (!examples.some((example) => exampleKind(example) === 'vulnerable')) {
      problems.push('no vulnerable example: nothing proves the check fires when the flaw is present');
    }
    if (!examples.some((example) => exampleKind(example) === 'clean')) {
      problems.push('no clean example: nothing proves the check stays quiet when the flaw is absent');
    }
  }
  return { check: check.id, source, ok: problems.length === 0, problems };
}

function textCases(check: DeclarativeCheck | PluginDefinition, timeoutMs?: number): ExampleCase[] {
  return (check.examples ?? []).map((example) => ({
    check: check.id,
    example,
    run: (directory) =>
      runCheckSet(
        {
          directory,
          declarative: 'version' in check ? [check] : [],
          plugins: 'version' in check ? [] : [check],
          iac: [],
          issues: [],
          sources: [],
        },
        directory,
        timeoutMs === undefined ? {} : { timeoutMs }
      ),
  }));
}

function iacCases(file: IacPackFile, checkId: string, examples: readonly IacExample[]): ExampleCase[] {
  const check = file.checks.find((definition) => definition.id === checkId);
  if (!check) return [];
  const single: IacPackFile = { source: file.source, checks: [check], examples: [] };
  return examples.map((example) => ({
    check: checkId,
    example,
    run: async (directory) => aggregate(runIacPack(single, directory)),
  }));
}

/** Runs every example in a loaded set and reports what passed. */
export async function runHarness(set: CheckSet, options: { timeoutMs?: number } = {}): Promise<HarnessReport> {
  const cases: ExampleCase[] = [];
  const conformance: ConformanceResult[] = [];

  for (const check of set.declarative) {
    conformance.push(conformanceFor(check, check.examples ?? [], `declarative:${check.id}`));
    cases.push(...textCases(check, options.timeoutMs));
  }
  for (const plugin of set.plugins) {
    conformance.push(conformanceFor(plugin, plugin.examples ?? [], `plugin:${plugin.id}`));
    cases.push(...textCases(plugin, options.timeoutMs));
  }
  for (const file of set.iac) {
    for (const check of file.checks) {
      const examples = file.examples.filter((example) => example.check === check.id);
      conformance.push(conformanceFor(check, examples, `iac:${file.source}`));
      cases.push(...iacCases(file, check.id, examples));
    }
  }

  const examples: ExampleResult[] = [];
  for (const testCase of cases) examples.push(await runExample(testCase));

  const failedExamples = examples.filter((example) => !example.ok).length;
  const failedConformance = conformance.filter((result) => !result.ok).length;
  const issues = [...set.issues];
  const failures = failedExamples + failedConformance + issues.filter((issue) => issue.severity === 'error').length;

  return { examples, conformance, issues, failures, passed: failures === 0 };
}
