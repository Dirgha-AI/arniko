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
import { DEFAULT_MAX_LOG_LIST_ENTRIES, parseMaxLogListEntries } from '../cli/logList.js';

interface Flags {
  [key: string]: string | boolean | string[];
}

/** The flags this command reads. Anything else is refused, as the other commands do. */
const KNOWN_FLAGS = new Set(['format', 'engine', 'timeout', 'json', 'help', 'max-log-list-entries']);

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
      if (next !== undefined && (!next.startsWith('-') || (key === 'max-log-list-entries' && /^-?\d+$/.test(next)))) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    if (arg === '-h') {
      flags['help'] = true;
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

USAGE
  arniko rules test [path] [--format table|json] [--engine <path>] [--timeout <seconds>]

  [path] is a directory to search, or a pack file. Default: the working
  directory. Every YAML file under it that declares '# pack: <id>' is a pack.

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

EXIT CODES
  0  every rule fired where it should and nowhere else
  1  a rule failed its fixtures, or a pack has a fault
  2  nothing was measured: no pack, no engine, or no report from the engine
`;

function pad(text: string, width: number): string {
  return text.length >= width ? text : text + ' '.repeat(width - text.length);
}

function table(report: RulesReport, maxLogListEntries: number = DEFAULT_MAX_LOG_LIST_ENTRIES): string {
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
    const failingRules = pack.rules.filter((rule) => rule.state !== 'pass');
    const shown = maxLogListEntries <= 0 ? failingRules : failingRules.slice(0, maxLogListEntries);
    for (const rule of shown) {
      lines.push(`  ${pad(rule.id, 34)} ${pad(rule.state, 15)} ${rule.detail}`);
    }
    if (shown.length < failingRules.length) {
      lines.push(`  … and ${failingRules.length - shown.length} more (--max-log-list-entries 0 shows all)`);
    }
  }

  for (const problem of report.problems) {
    lines.push('');
    lines.push(problem);
  }

  if (report.notTested.length > 0) {
    lines.push('');
    const shown = maxLogListEntries <= 0 ? report.notTested : report.notTested.slice(0, maxLogListEntries);
    const omitted = report.notTested.length - shown.length;
    const listed = shown.map((entry) => `${entry.file} (${entry.format})`).join(', ');
    const one = report.notTested.length === 1;
    lines.push(
      `${report.notTested.length} pack${one ? '' : 's'} ${one ? 'holds' : 'hold'} another format and ${one ? 'was' : 'were'} not tested: ${listed}${omitted > 0 ? ` … and ${omitted} more (--max-log-list-entries 0 shows all)` : ''}.`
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
  }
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
  if (sub !== 'test') {
    console.error(`Unknown rules command: ${sub}. The only command is 'test'.`);
    return 2;
  }

  const format = str(flags['format']) ?? (flags['json'] !== undefined ? 'json' : 'table');
  if (format !== 'table' && format !== 'json') {
    console.error(`--format must be 'table' or 'json', got '${format}'.`);
    return 2;
  }

  const target = resolve(positional[1] ?? '.');

  // A pack file named directly is the pack under test; a directory is searched.
  // Naming a file and being answered about every pack beside it would give a
  // reader a coverage figure for packs they did not ask about.
  const single = /\.ya?ml$/.test(basename(target));
  const root = single ? dirname(target) : target;

  let maxLogListEntries = DEFAULT_MAX_LOG_LIST_ENTRIES;
  const maxRaw = str(flags['max-log-list-entries']);
  if (maxRaw !== undefined) {
    const parsed = parseMaxLogListEntries(maxRaw);
    if ('error' in parsed) {
      console.error(parsed.error);
      return 2;
    }
    maxLogListEntries = parsed.value;
  }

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
    });
  } catch (error) {
    console.error(`arniko rules test could not run: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }

  console.log(format === 'json' ? JSON.stringify(report, null, 2) : table(report, maxLogListEntries));

  if (report.status === 'passed') return 0;
  return report.status === 'failed' ? 1 : 2;
}
