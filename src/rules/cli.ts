/**
 * `arniko rules test` — run every rule in a pack against its fixtures.
 *
 * The command exists so a rule pack can be tested the way code is tested, by
 * the pack's own repository, without this repository's suite: point it at a
 * checkout, it finds the packs by the header they declare, runs the engine over
 * each pack's fixtures, and reports one line per rule that fails and a coverage
 * figure per pack.
 *
 * Exit codes follow `arniko verify`: 0 every rule passed, 1 a rule or a pack
 * failed its fixtures, 2 nothing was measured — no pack found, no engine, or an
 * engine that could not report. The distinction is the point. A command that
 * returned 0 because it never ran would be the defect it exists to catch.
 */

import { basename, dirname, resolve } from 'node:path';
import { testPacks, type RulesReport } from './verdict.js';
import { validatePacks, type ValidationReport } from './validate.js';

interface Flags {
  [key: string]: string | boolean | string[];
}

/** The flags this command reads. Anything else is refused, as the other commands do. */
const KNOWN_FLAGS = new Set(['format', 'engine', 'timeout', 'json', 'help', 'annotations']);

function parseFlags(argv: string[]): { positional: string[]; flags: Flags; unknown: string[] } {
  const flags: Flags = {};
  const positional: string[] = [];
  const unknown: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
        continue;
      }
      const key = arg.slice(2);
      if (!KNOWN_FLAGS.has(key)) {
        unknown.push(arg);
        continue;
      }
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      unknown.push(arg);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags, unknown };
}

function str(value: string | boolean | string[] | undefined): string | undefined {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

const STATES = ['never-fires', 'false-positive', 'not-read', 'untested', 'unmeasured'] as const;

const HELP = `arniko rules test — run every rule in a pack against its fixtures
arniko rules validate — check rule files without running the engine

USAGE
  arniko rules test [path] [--format table|json] [--engine <path>] [--timeout <seconds>]
                    [--annotations <file-or-dir>]
  arniko rules validate [path] [--format table|json]

  [path] is a directory to search, or a pack file. Default: the working
  directory. Every YAML file under it that declares '# pack: <id>' is a pack.

INLINE ANNOTATIONS
  A test file beside the pack (named after it, or under tests/) may carry
  Semgrep-style comments: 'ruleid: <id>' must fire on the next line, 'ok: <id>'
  must not, and 'todoruleid:' / 'todook:' are tolerated either way. A
  '<name>.fixed.<ext>' file beside it holds the text the rule's fix: must
  produce. --annotations names a file or directory to read instead.

WHAT A PACK DECLARES
  # pack: <id>                 required, so a finding can cite its pack
  # version: <major.minor.patch> required, so a changed rule changes the number
  # fixtures: <dir>            optional, default <pack dir>/fixtures
  # fixture-name: rule|class   optional, default rule — the last segment of the
                              rule id, or 'class' for the second segment

  Each rule needs three fixtures under <fixtures>/<name>/:
    vulnerable/  a defect the rule must report
    safe/        the same code with the weakness removed, which it must not
    negative/    code that looks wrong and is not, which nothing may report

VALIDATE
  Checks the YAML, the pack header when one is present, the rule ids, and the
  fields every rule needs: languages, message, severity and at least one pattern
  (or both taint sources and sinks). It does not need the engine.

EXIT CODES
  0  every rule fired where it should and nowhere else (test); every rule file is valid (validate)
  1  a rule failed its fixtures, or a pack has a fault (test); a rule file has a problem (validate)
  2  nothing was measured: no pack, no engine, or no report from the engine (test); no rule file found (validate)
`;

function pad(text: string, width: number): string {
  return text.length >= width ? text : text + ' '.repeat(width - text.length);
}

function table(report: RulesReport): string {
  const lines: string[] = [];
  const headings = ['pack', 'version', 'rules', 'passed', ...STATES.map((state) => state), 'coverage'];
  const rows = report.packs.map((pack) => {
    const counts = STATES.map((state) => String(pack.rules.filter((rule) => rule.state === state).length));
    return [
      pack.id === '' ? '(no id)' : pack.id,
      pack.version === '' ? '(none)' : pack.version,
      String(pack.coverage.rules),
      String(pack.coverage.passed),
      ...counts,
      pack.engine.status === 'ok' ? `${pack.coverage.percent.toFixed(1)}%` : '—',
    ];
  });
  const widths = headings.map((heading, index) =>
    Math.max(heading.length, ...rows.map((row) => (row[index] ?? '').length))
  );
  lines.push(headings.map((heading, index) => pad(heading, widths[index] ?? heading.length)).join('  ').trimEnd());
  for (const row of rows) {
    lines.push(row.map((cell, index) => pad(cell, widths[index] ?? cell.length)).join('  ').trimEnd());
  }

  const failing = report.packs.filter((pack) => pack.engine.status !== 'ok' || pack.problems.length > 0 || pack.rules.some((rule) => rule.state !== 'pass'));
  for (const pack of failing) {
    lines.push('');
    lines.push(`${pack.id === '' ? '(no id)' : pack.id} ${pack.version}  ${pack.file}`);
    if (pack.engine.status === 'not-run') lines.push(`  not measured  ${pack.engine.reason ?? ''}`);
    if (pack.engine.status === 'skipped') lines.push(`  not measured  ${pack.engine.reason ?? ''}`);
    for (const problem of pack.problems) lines.push(`  pack          ${problem}`);
    for (const rule of pack.rules) {
      if (rule.state === 'pass') continue;
      lines.push(`  ${pad(rule.id, 34)} ${pad(rule.state, 15)} ${rule.detail}`);
    }
  }

  for (const pack of report.packs) {
    const annotations = pack.annotations;
    if (annotations === undefined) continue;
    const failedChecks = annotations.checks.filter((check) => check.state === 'missing' || check.state === 'unexpected');
    const failedFixes = annotations.fixes.filter((fix) => fix.state !== 'pass');
    if (failedChecks.length === 0 && failedFixes.length === 0 && annotations.problems.length === 0) continue;
    lines.push('');
    lines.push(`${pack.id === '' ? '(no id)' : pack.id} ${pack.version}  annotations`);
    for (const check of failedChecks) lines.push(`  ${pad(check.kind, 12)} ${pad(check.ruleId, 34)} ${check.detail}`);
    for (const fix of failedFixes) lines.push(`  ${pad('fix', 12)} ${pad(fix.file, 34)} ${fix.detail}`);
    for (const problem of annotations.problems) lines.push(`  annotation   ${problem}`);
  }

  for (const problem of report.problems) {
    lines.push('');
    lines.push(problem);
  }

  if (report.notTested.length > 0) {
    lines.push('');
    lines.push(
      `${report.notTested.length} pack${report.notTested.length === 1 ? '' : 's'} hold another format and were not tested: ${report.notTested
        .slice(0, 3)
        .map((entry) => `${entry.file} (${entry.format})`)
        .join(', ')}${report.notTested.length > 3 ? ` and ${report.notTested.length - 3} more` : ''}.`
    );
  }

  lines.push('');
  const engine = `${report.engine.binary}${report.engine.version === null ? '' : ` ${report.engine.version}`}`;
  const packs = `${report.totals.packs} pack${report.totals.packs === 1 ? '' : 's'}`;
  if (!report.totals.measured) {
    // No engine report anywhere, so there is no coverage to state: a zero here
    // would read as a measured zero, and the run has not measured anything.
    lines.push(
      `No rule was tested, so no pack is covered. ${report.totals.rules} rule${
        report.totals.rules === 1 ? '' : 's'
      } ${report.totals.rules === 1 ? 'was' : 'were'} found in ${packs}.`
    );
  } else {
    const faults = report.problems.length + report.packs.reduce((total, pack) => total + pack.problems.length, 0);
    const clauses: string[] = [];
    if (faults > 0) clauses.push(`${faults} pack fault${faults === 1 ? '' : 's'} above fail${faults === 1 ? 's' : ''} the run too`);
    // A rule the engine never reported on is unknown, not zero, and the
    // coverage figure counts it as not passing. Saying so keeps the figure
    // from reading as a measurement of rules nobody ran.
    if (report.totals.unmeasured > 0) {
      clauses.push(
        `${report.totals.unmeasured} rule${report.totals.unmeasured === 1 ? ' was' : 's were'} not measured`
      );
    }
    lines.push(
      `${report.totals.passed} of ${report.totals.rules} rules passed across ${packs}${
        clauses.length === 0 ? '' : `; ${clauses.join('; ')}`
      }. Coverage ${report.totals.percent.toFixed(1)}%, measured by ${engine}.`
    );
    const annotations = report.totals.annotations;
    if (annotations.checks > 0 || annotations.fixes > 0) {
      const fixPart =
        annotations.fixes > 0 ? `; ${annotations.fixesPassed} of ${annotations.fixes} fix tests matched` : '';
      lines.push(
        `Annotations: ${annotations.passed} of ${annotations.checks} checks passed, ${annotations.failed} failed, ${annotations.todo} todo${fixPart}.`
      );
    }
  }
  return lines.join('\n');
}

function validationTable(report: ValidationReport): string {
  if (report.packs.length === 0) {
    return `No rule file was found.${report.problems.length > 0 ? `\n${report.problems.join('\n')}` : ''}`;
  }
  const lines: string[] = [];
  const headings = ['pack', 'version', 'rules', 'problems', 'file'];
  const rows = report.packs.map((pack) => [
    pack.id === '' ? '(no id)' : pack.id,
    pack.version === '' ? '(none)' : pack.version,
    String(pack.rules),
    String(pack.problems.length),
    pack.file,
  ]);
  const widths = headings.map((heading, index) =>
    Math.max(heading.length, ...rows.map((row) => (row[index] ?? '').length))
  );
  lines.push(headings.map((heading, index) => pad(heading, widths[index] ?? heading.length)).join('  ').trimEnd());
  for (const row of rows) {
    lines.push(row.map((cell, index) => pad(cell, widths[index] ?? cell.length)).join('  ').trimEnd());
  }
  for (const problem of report.problems) lines.push('', problem);
  for (const pack of report.packs) {
    for (const problem of pack.problems) lines.push('', problem);
  }
  lines.push('');
  lines.push(
    report.status === 'valid'
      ? `${report.totals.rules} rule${report.totals.rules === 1 ? '' : 's'} in ${report.totals.packs} rule file${report.totals.packs === 1 ? '' : 's'} valid.`
      : `${report.totals.problems} problem${report.totals.problems === 1 ? '' : 's'} in ${report.totals.packs} rule file${report.totals.packs === 1 ? '' : 's'}.`
  );
  return lines.join('\n');
}

export async function handleRulesCommand(argv: string[]): Promise<number> {
  const { positional, flags, unknown } = parseFlags(argv);
  const sub = positional[0];

  if (unknown.length > 0) {
    console.error(`Unknown option: ${unknown[0]}. Run 'arniko rules help' for the flags it takes.`);
    return 2;
  }

  if (sub === undefined || sub === 'help' || sub === '--help' || flags['help'] !== undefined) {
    console.log(HELP);
    return 0;
  }
  if (sub !== 'test' && sub !== 'validate') {
    console.error(`Unknown rules command: ${sub}. The commands are 'test' and 'validate'.`);
    return 2;
  }

  const format = str(flags['format']) ?? (flags['json'] !== undefined ? 'json' : 'table');
  if (format !== 'table' && format !== 'json') {
    console.error(`--format must be 'table' or 'json', got '${format}'.`);
    return 2;
  }

  if (sub === 'validate') {
    const target = resolve(positional[1] ?? '.');
    const single = /\.ya?ml$/.test(basename(target));
    let report: ValidationReport;
    try {
      report = validatePacks({
        root: single ? dirname(target) : target,
        ...(single ? { packs: [target] } : {}),
      });
    } catch (error) {
      console.error(`arniko rules validate could not run: ${error instanceof Error ? error.message : String(error)}`);
      return 2;
    }
    console.log(format === 'json' ? JSON.stringify(report, null, 2) : validationTable(report));
    return report.status === 'valid' ? 0 : report.status === 'invalid' ? 1 : 2;
  }

  const target = resolve(positional[1] ?? '.');

  // A pack file named directly is the pack under test; a directory is searched.
  // Naming a file and being answered about every pack beside it would give a
  // reader a coverage figure for packs they did not ask about.
  const single = /\.ya?ml$/.test(basename(target));
  const root = single ? dirname(target) : target;

  const timeoutSeconds = Number(str(flags['timeout']) ?? '300');
  if (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0) {
    console.error(`--timeout must be a positive number of seconds, got '${str(flags['timeout']) ?? ''}'.`);
    return 2;
  }

  let report: RulesReport;
  try {
    report = await testPacks({
      root,
      ...(single ? { packs: [target] } : {}),
      binary: str(flags['engine']) ?? 'opengrep',
      timeoutMs: Math.round(timeoutSeconds * 1000),
      ...(str(flags['annotations']) !== undefined ? { annotations: str(flags['annotations']) as string } : {}),
    });
  } catch (error) {
    console.error(`arniko rules test could not run: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }

  console.log(format === 'json' ? JSON.stringify(report, null, 2) : table(report));

  if (report.status === 'passed') return 0;
  return report.status === 'failed' ? 1 : 2;
}
