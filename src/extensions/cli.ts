/**
 * `arniko check` — lint, test, list, run and describe third-party checks.
 *
 * Kept out of `src/cli.ts` beyond a dispatch line, the same way `src/graph` is. A
 * command that proves nothing fails: `check test` exits non-zero when a check has
 * no examples, when an example did not fire, and when a check could not run.
 */

import { compatibilityStatement } from './compat.js';
import { runHarness } from './harness.js';
import { CheckSetError, loadCheckSet, runCheckSet } from './runner.js';
import type { CheckIssue } from './types.js';

interface Flags {
  [key: string]: string | boolean;
}

function parseFlags(argv: string[]): {
  command: string | null;
  commandIndex: number;
  positional: string[];
  flags: Flags;
} {
  const flags: Flags = {};
  const positional: string[] = [];
  let command: string | null = null;
  let commandIndex = -1;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg.startsWith('-') && !arg.startsWith('--')) {
      // `check` has no short flags, and a silently ignored one is a typo a user
      // never learns about.
      flags[arg.slice(1)] = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const withoutPrefix = arg.slice(2);
      const equals = withoutPrefix.indexOf('=');
      if (equals > 0) {
        flags[withoutPrefix.slice(0, equals)] = withoutPrefix.slice(equals + 1);
        continue;
      }
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        flags[withoutPrefix] = next;
        i += 1;
      } else {
        flags[withoutPrefix] = true;
      }
      continue;
    }
    if (command === null) {
      command = arg;
      commandIndex = i;
    } else {
      positional.push(arg);
    }
  }

  return { command, commandIndex, positional, flags };
}

function usage(): void {
  console.log(`
arniko check — third-party checks

USAGE
  arniko check lint [path]                  Validate check documents and plugins
  arniko check test [path]                  Run every check's examples; fail if one does not fire
  arniko check list [path]                  List the checks a bundle holds
  arniko check run [path] --target <dir>    Run a bundle against a tree
  arniko check sdk [--json]                 Print the compatibility contract

A bundle holds *.check.yaml (text checks), *.check.mjs (plugins), *.iac.yaml
(infrastructure checks in the shipped pack format) and *.rules.yaml (rule
collections under a top-level rules key).

OPTIONS
  --json          Machine-readable output
  --target <dir>  The tree to run checks against (default: .)
`);
}

function printIssues(issues: readonly CheckIssue[]): number {
  for (const issue of issues) {
    console.error(`  ${issue.severity}  ${issue.source} ${issue.path}: ${issue.message}`);
  }
  return issues.filter((issue) => issue.severity === 'error').length;
}

async function lint(positional: readonly string[], flags: Flags): Promise<number> {
  const target = positional[0] ?? '.';
  const set = await loadCheckSet(target);
  const errors = set.issues.filter((issue) => issue.severity === 'error');

  if (flags['json'] === true) {
    const total = set.declarative.length + set.plugins.length + set.iac.reduce((count, file) => count + file.checks.length, 0);
    console.log(JSON.stringify({ checks: total, issues: set.issues }, null, 2));
    return errors.length > 0 ? 1 : 0;
  }

  if (set.issues.length === 0) {
    const total = set.declarative.length + set.plugins.length + set.iac.reduce((count, file) => count + file.checks.length, 0);
    console.log(`${total} check(s) in ${target} validate.`);
    return 0;
  }

  console.error(`${errors.length} error(s) in ${target}:`);
  printIssues(set.issues);
  return errors.length > 0 ? 1 : 0;
}

async function test(positional: readonly string[], flags: Flags): Promise<number> {
  const target = positional[0] ?? '.';
  const set = await loadCheckSet(target);
  const report = await runHarness(set);

  if (flags['json'] === true) {
    console.log(JSON.stringify(report, null, 2));
    return report.passed ? 0 : 1;
  }

  if (set.issues.length > 0) {
    console.error(`${set.issues.length} load error(s) in ${target}:`);
    printIssues(set.issues);
  }

  for (const result of report.conformance) {
    if (!result.ok) {
      console.error(`FAIL  ${result.check}`);
      for (const problem of result.problems) console.error(`        ${problem}`);
    }
  }

  for (const example of report.examples) {
    const label = example.kind === 'vulnerable' ? 'fires on vulnerable' : 'quiet on clean';
    if (example.ok) {
      console.log(`ok    ${example.check} :: ${example.example} (${label})`);
    } else {
      console.error(`FAIL  ${example.check} :: ${example.example} (${label})`);
      for (const problem of example.problems) console.error(`        ${problem}`);
    }
  }

  const total = report.examples.length;
  const failed = report.failures;
  if (report.passed) {
    console.log(`${total} example(s) passed.`);
    return 0;
  }
  console.error(`${failed} problem(s) across ${total} example(s).`);
  return 1;
}

async function list(positional: readonly string[], flags: Flags): Promise<number> {
  const target = positional[0] ?? '.';
  const set = await loadCheckSet(target);

  const checks = [
    ...set.declarative.map((check) => ({ id: check.id, name: check.name, severity: check.severity, source: 'document' })),
    ...set.plugins.map((plugin) => ({ id: plugin.id, name: plugin.name, severity: plugin.severity, source: 'plugin' })),
    ...set.iac.flatMap((file) =>
      file.checks.map((check) => ({ id: check.id, name: check.name, severity: check.severity, source: 'iac' }))
    ),
  ].sort((a, b) => a.id.localeCompare(b.id));

  if (flags['json'] === true) {
    console.log(JSON.stringify({ checks, issues: set.issues }, null, 2));
    return set.issues.some((issue) => issue.severity === 'error') ? 1 : 0;
  }

  if (checks.length === 0) {
    console.error(`no checks in ${target}`);
    return 1;
  }
  for (const check of checks) {
    console.log(`${check.severity.padEnd(8)} ${check.id.padEnd(40)} ${check.source.padEnd(9)} ${check.name}`);
  }
  return 0;
}

async function run(positional: readonly string[], flags: Flags): Promise<number> {
  const directory = positional[0] ?? '.';
  const target = typeof flags['target'] === 'string' ? flags['target'] : '.';
  const set = await loadCheckSet(directory);
  const run = await runCheckSet(set, target);

  if (flags['json'] === true) {
    console.log(JSON.stringify(run, null, 2));
    return run.status === 'failed' ? 1 : 0;
  }

  for (const check of run.checks) {
    const counts = `${check.findings.length} finding(s) in ${check.examined.files} file(s)`;
    if (check.status === 'completed') console.log(`ok      ${check.id.padEnd(40)} ${counts}`);
    else console.error(`${check.status.padEnd(7)} ${check.id.padEnd(40)} ${check.reason ?? ''}`);
  }

  for (const finding of run.findings) {
    const location = `${finding.location?.file ?? '?'}:${finding.location?.line ?? '?'}`;
    console.log(`  ${finding.severity.padEnd(8)} ${finding.ruleId} ${location} ${finding.evidence ?? ''}`);
  }

  const skipped = run.checks.filter((check) => check.status === 'skipped').length;
  const summary = `${run.findings.length} finding(s) in ${run.examined.files} file(s) examined`;
  console.log(`${summary}${skipped > 0 ? `, ${skipped} check(s) had nothing to read` : ''}; status ${run.status}.`);
  if (run.status === 'failed') console.error(run.reason);
  return run.status === 'failed' ? 1 : 0;
}

type Command = (positional: readonly string[], flags: Flags) => Promise<number>;

/** A bundle that cannot be read is a failed command, not a crash. */
function guarded(command: Command): Command {
  return async (positional, flags) => {
    try {
      return await command(positional, flags);
    } catch (error) {
      if (error instanceof CheckSetError) {
        console.error(error.message);
        return 1;
      }
      throw error;
    }
  };
}

/** Exposed so tests can call one command without the process exit that follows. */
export const commands = { lint: guarded(lint), test: guarded(test), list: guarded(list), run: guarded(run) };

/** Flags `check` accepts. Anything else is refused, as every other command does. */
const KNOWN_FLAGS = new Set(['json', 'target', 'help', 'h']);

/** The entry point `arniko check ...` dispatches to. */
export async function handleCheckCommand(argv: string[]): Promise<number> {
  const { command, positional, flags } = parseFlags(argv);

  if (flags['help'] === true || flags['h'] === true) {
    usage();
    return 0;
  }

  const unknown = Object.keys(flags).filter((flag) => !KNOWN_FLAGS.has(flag));
  if (unknown.length > 0) {
    for (const flag of unknown) console.error(`Unknown option: ${flag.length === 1 ? '-' : '--'}${flag}`);
    console.error('Run "arniko check --help" for the subcommands and flags.');
    return 2;
  }

  switch (command) {
    case 'lint':
      return await commands.lint(positional, flags);
    case 'test':
      return await commands.test(positional, flags);
    case 'list':
      return await commands.list(positional, flags);
    case 'run':
      return await commands.run(positional, flags);
    case 'sdk':
      console.log(JSON.stringify(compatibilityStatement(), null, 2));
      return 0;
    default:
      usage();
      return 2;
  }
}
