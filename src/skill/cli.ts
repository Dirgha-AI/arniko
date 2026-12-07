/**
 * `arniko skill scan <path>` — scan one skill directory and print a verdict.
 *
 * A skill is a directory holding a `SKILL.md` plus the scripts it bundles. The
 * scan reuses Arniko's existing in-process credential pipeline rather than
 * writing a parallel scanner:
 *
 * - file enumeration is `walkTextFiles` from `src/secrets/detect.ts`, so the
 *   skip directories, the binary-extension list, the size limit and the
 *   "symbolic links are not followed" rule are the scanner's own, not a copy;
 * - each selected file is run through `SecretsScanner` (`src/secrets/index.ts`),
 *   whose per-file path (`detectFile` for a non-directory target) is the seam
 *   that takes an in-memory file list: no git repository, no project scaffold
 *   and no temp copy of the tree are needed.
 *
 * Only `SKILL.md` and script files are selected: a script is a file with a
 * known script extension, or an extensionless text file (bundled tools often
 * carry no extension). Other text files in the tree (docs, examples) are not
 * scanned, so a finding always names a file the skill actually runs or reads
 * as instructions.
 *
 * Nothing is written anywhere: not into the target, not beside it. The scan
 * is read-only and the verdict goes to stdout (one JSON object with `--json`).
 *
 * Exit codes: 0 clean, 1 findings present (at any severity), 2 usage or
 * target error, or the scan could not complete. This is a verdict verb, like
 * `arniko iac` (0 no check failed, 1 a check failed, 2 nothing analysed) and
 * `arniko review` (0 pass, 1 blocked, 2 could not run).
 *
 * `--fail-on <severity>` mirrors the `arniko scan` gate flag of the same
 * spelling (`src/cli.ts`): with it, exit 1 only when at least one finding is
 * at or above the threshold, and findings below it are still printed but
 * exit 0. Without it, any finding fails, exactly as before. The bare-severity
 * form only is taken here (no `none`, no `<state>:<severity>` pairs); an
 * unrecognised value is a usage error (exit 2).
 *
 * The JSON `verdict` field is *not* the threshold decision: it stays
 * "clean" / "findings" / "error" by the presence of findings, so a run with
 * only below-threshold findings still reports `verdict: "findings"`. When
 * `--fail-on` is given, the JSON gains two additive fields, `failOn` (the
 * threshold severity) and `thresholdTripped` (whether any finding reached
 * it); with no flag neither field is present and the output is unchanged.
 */

import { existsSync, lstatSync, statSync } from 'node:fs';
import { extname, join, relative, resolve, sep } from 'node:path';
import { SEVERITIES, type Severity } from '../contract/types.js';
import { severityRank } from '../scanners/contract.js';
import { walkTextFiles } from '../secrets/detect.js';
import { SecretsScanner } from '../secrets/index.js';
import type { ScanFinding } from '../types/index.js';

const SCRIPT_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.fish',
  '.py', '.rb', '.pl', '.pm', '.php',
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.mts', '.cts',
  '.ps1', '.psm1', '.bat', '.cmd',
  '.lua', '.r', '.jl', '.groovy',
  '.go', '.java', '.kt', '.kts', '.scala', '.cs',
  '.c', '.h', '.cc', '.cpp', '.hpp', '.rs', '.swift',
  '.ex', '.exs', '.erl', '.hs', '.clj', '.cljs',
]);

interface SkillFinding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
}

type Verdict = 'clean' | 'findings' | 'error';

interface ScanReport {
  path: string;
  /**
   * By presence of findings only, never by the `--fail-on` threshold: a run
   * whose findings are all below the threshold is still `"findings"`.
   */
  verdict: Verdict;
  findings: SkillFinding[];
  counts: Record<'total' | Severity, number>;
  error?: string;
  /** The `--fail-on` threshold, present only when the flag was given. */
  failOn?: Severity;
  /** Whether any finding is at or above `failOn`; present only with the flag. */
  thresholdTripped?: boolean;
}

const USAGE = `arniko skill — scan a skill directory with Arniko's review pipeline

USAGE
  arniko skill scan <path> [--json] [--fail-on <severity>]

  <path>       A directory holding a SKILL.md and the scripts it bundles
  --json       Print one machine-readable verdict object to stdout:
               {path, verdict, findings:[{ruleId, severity, file, line, message}], counts}
               verdict is "clean", "findings" or "error" by the presence of
               findings, never by the --fail-on threshold. With --fail-on the
               object also carries failOn (the threshold severity) and
               thresholdTripped (whether any finding reached it)
  --fail-on <severity>
               Fail (exit 1) only on a finding at or above this severity:
               critical, high, medium, low or info. Findings below it are
               still printed. Without this flag any finding fails. An
               unrecognised value is a usage error (exit 2)
  --help, -h   This text

  Scanned: SKILL.md plus script files in the tree (known script extensions,
  and extensionless text files), enumerated with the credential scanner's own
  walk, so symbolic links are not followed out of the tree. The scan writes
  nothing: no report lands in the target or beside it.

EXIT CODES
  0  clean — no finding in SKILL.md or the bundled scripts; or, with
     --fail-on, no finding at or above the threshold (findings below it are
     still printed, and the verdict still says "findings")
  1  findings — at least one finding at or above the --fail-on threshold, or
     (with no --fail-on) at least one finding at any severity
  2  usage or target error (no such directory, no SKILL.md, an unrecognised
     --fail-on value), or the scan could not complete; with --json the
     verdict object says "error"
`;

function emptyCounts(): ScanReport['counts'] {
  return { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function toPosix(path: string): string {
  return path.split(sep).join('/');
}

interface Parsed {
  subcommand: string | null;
  positional: string[];
  json: boolean;
  help: boolean;
  unknown: string[];
  /** The validated `--fail-on` threshold, or null when the flag was not given. */
  failOn: Severity | null;
  /** Why the `--fail-on` value was rejected, when it was given but unusable. */
  failOnError: string | null;
}

function parseFailOnValue(
  raw: string,
): { severity: Severity; error: null } | { severity: null; error: string } {
  const severity = raw.trim().toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(severity)) {
    return { severity: severity as Severity, error: null };
  }
  return {
    severity: null,
    error: `--fail-on ${raw}: "${raw}" is not a severity. Use one of ${SEVERITIES.join(', ')}.`,
  };
}

function parse(argv: string[]): Parsed {
  const positional: string[] = [];
  const unknown: string[] = [];
  let json = false;
  let help = false;
  let endOfOptions = false;
  let failOn: Severity | null = null;
  let failOnError: string | null = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (endOfOptions) {
      positional.push(arg);
      continue;
    }
    if (arg === '--') {
      endOfOptions = true;
      continue;
    }
    if (arg === '--json') {
      json = true;
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--fail-on') {
      // As in `arniko scan`: a flag typed with no value is a mistake, not a
      // request for a default, and the next flag is not swallowed as its value.
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-')) {
        failOn = null;
        failOnError = `--fail-on needs a value: a severity (${SEVERITIES.join(', ')})`;
      } else {
        i += 1;
        const parsed = parseFailOnValue(next);
        failOn = parsed.severity;
        failOnError = parsed.error;
      }
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const raw = arg.slice('--fail-on='.length);
      if (raw.trim() === '') {
        failOn = null;
        failOnError = `--fail-on needs a value: a severity (${SEVERITIES.join(', ')})`;
      } else {
        const parsed = parseFailOnValue(raw);
        failOn = parsed.severity;
        failOnError = parsed.error;
      }
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      unknown.push(arg);
      continue;
    }
    positional.push(arg);
  }
  const [first, ...rest] = positional;
  return { subcommand: first ?? null, positional: rest, json, help, unknown, failOn, failOnError };
}

function severityOf(finding: ScanFinding): Severity {
  return (SEVERITIES as readonly string[]).includes(finding.severity)
    ? (finding.severity as Severity)
    : 'info';
}

function sortFindings(findings: SkillFinding[]): SkillFinding[] {
  return [...findings].sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.ruleId.localeCompare(b.ruleId),
  );
}

function renderHuman(report: ScanReport, scanned: string[]): string {
  const lines: string[] = [];
  lines.push(`arniko skill scan ${report.path}`);
  lines.push(
    `scanned ${scanned.length} file(s): ${scanned.length > 0 ? scanned.join(', ') : '(none)'}`,
  );
  if (report.verdict === 'error') {
    lines.push(`error: ${report.error ?? 'the scan could not complete'}`);
  } else if (report.findings.length === 0) {
    lines.push('no findings');
  } else {
    for (const severity of SEVERITIES) {
      const group = report.findings.filter((finding) => finding.severity === severity);
      if (group.length === 0) continue;
      lines.push(`${severity} (${group.length})`);
      for (const finding of group) {
        lines.push(`  ${finding.file}:${finding.line}  ${finding.ruleId}  ${finding.message}`);
      }
    }
    if (report.failOn !== undefined && report.thresholdTripped === false) {
      // Findings exist but none reached the threshold: they are printed
      // above, and this line says why the exit code is still 0 instead of
      // letting the run read as clean.
      lines.push(
        `${report.findings.length} finding(s) below fail-on threshold ${report.failOn}`,
      );
    }
  }
  lines.push(`verdict: ${report.verdict}`);
  return `${lines.join('\n')}\n`;
}

/** The one stdout write, synchronous so process.exit cannot truncate a pipe. */
function writeStdout(text: string): void {
  process.stdout.write(text);
}

function fail(
  path: string,
  message: string,
  json: boolean,
  failOn: Severity | null = null,
): number {
  if (json) {
    const report: ScanReport = {
      path,
      verdict: 'error',
      findings: [],
      counts: emptyCounts(),
      error: message,
      ...(failOn === null ? {} : { failOn, thresholdTripped: false }),
    };
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    console.error(message);
  }
  return 2;
}

/**
 * The files a skill scan reads: SKILL.md at the root, plus script files
 * anywhere below it. Enumeration is the credential scanner's own walk, so a
 * symbolic link inside the tree is skipped and named, never followed out of
 * the tree, and vendored/sized-out files are excluded exactly as a scan
 * excludes them.
 */
function selectFiles(root: string): { files: string[]; skippedSymlinks: number } {
  const { files, skipped } = walkTextFiles(root);
  const skippedSymlinks = skipped.filter((entry) => entry.reason.includes('symbolic link')).length;
  const selected = files.filter((file) => {
    const rel = toPosix(relative(root, file));
    if (rel === 'SKILL.md') return true;
    const ext = extname(rel).toLowerCase();
    return ext === '' ? true : SCRIPT_EXTENSIONS.has(ext);
  });
  return { files: selected, skippedSymlinks };
}

/** The real command. Exported so `src/cli.ts` needs one dispatch line. */
export async function handleSkillCommand(argv: string[]): Promise<number> {
  const parsed = parse(argv);
  if (parsed.help) {
    writeStdout(USAGE);
    return 0;
  }
  if (parsed.subcommand === null) {
    return fail('', 'arniko skill needs a subcommand: scan <path> (try --help)', parsed.json, parsed.failOn);
  }
  if (parsed.subcommand !== 'scan') {
    return fail(
      '',
      `unknown skill subcommand: ${parsed.subcommand} (the only one is: scan <path>)`,
      parsed.json,
      parsed.failOn,
    );
  }
  if (parsed.failOnError !== null) {
    return fail(parsed.positional[0] ?? '', parsed.failOnError, parsed.json);
  }
  if (parsed.unknown.length > 0) {
    for (const flag of parsed.unknown) console.error(`Unknown option: ${flag}`);
    console.error('Run "arniko skill scan --help" for the options this command accepts.');
    // A JSON caller still gets one parseable object on stdout, not prose.
    if (parsed.json) {
      return fail(
        parsed.positional[0] ?? '',
        `unknown option: ${parsed.unknown.join(' ')}`,
        true,
        parsed.failOn,
      );
    }
    return 2;
  }
  if (parsed.positional.length !== 1) {
    return fail(
      parsed.positional[0] ?? '',
      'arniko skill scan needs exactly one <path>: a directory holding SKILL.md',
      parsed.json,
      parsed.failOn,
    );
  }

  const root = resolve(parsed.positional[0] as string);

  let stat;
  try {
    stat = statSync(root);
  } catch {
    return fail(root, `${root}: no such directory`, parsed.json, parsed.failOn);
  }
  if (!stat.isDirectory()) {
    return fail(root, `${root}: not a directory; skill scan reads a skill directory`, parsed.json, parsed.failOn);
  }

  const manifest = join(root, 'SKILL.md');
  if (!existsSync(manifest)) {
    return fail(root, `${root}: no SKILL.md; not a skill directory`, parsed.json, parsed.failOn);
  }
  if (lstatSync(manifest).isSymbolicLink()) {
    return fail(root, `${manifest}: SKILL.md is a symbolic link; not followed`, parsed.json, parsed.failOn);
  }

  const { files, skippedSymlinks } = selectFiles(root);
  const scanned = files.map((file) => toPosix(relative(root, file)));

  const scanner = new SecretsScanner({});
  const collected: SkillFinding[] = [];
  for (const file of files) {
    let result;
    try {
      result = await scanner.run({ type: 'codebase', identifier: file });
    } catch (error) {
      return fail(
        root,
        `${root}: the scan could not complete: ${error instanceof Error ? error.message : String(error)}`,
        parsed.json,
        parsed.failOn,
      );
    }
    if (result.status === 'failed') {
      return fail(
        root,
        `${root}: the scan could not complete: ${result.error ?? 'the scanner reported failure'}`,
        parsed.json,
        parsed.failOn,
      );
    }
    for (const finding of result.findings ?? []) {
      // The per-file path names a finding by the file's basename, so the
      // tree-relative path is the scanned file's own, not a remap of the
      // location the scanner echoed back.
      const rel = toPosix(relative(root, file));
      collected.push({
        ruleId: finding.ruleId ?? finding.id,
        severity: severityOf(finding),
        file: rel,
        line: finding.location?.line ?? 1,
        message: finding.description ?? finding.title ?? finding.ruleId ?? 'finding',
      });
    }
  }

  const findings = sortFindings(collected);
  const counts = emptyCounts();
  for (const finding of findings) {
    counts.total += 1;
    counts[finding.severity] += 1;
  }
  // The verdict is by presence; only the exit code (and, with the flag, the
  // additive JSON fields) knows about the threshold.
  const thresholdTripped =
    parsed.failOn === null
      ? undefined
      : findings.some(
          (finding) => severityRank(finding.severity) >= severityRank(parsed.failOn as Severity),
        );
  const report: ScanReport = {
    path: root,
    verdict: findings.length > 0 ? 'findings' : 'clean',
    findings,
    counts,
    ...(parsed.failOn === null
      ? {}
      : { failOn: parsed.failOn, thresholdTripped: thresholdTripped as boolean }),
  };

  if (parsed.json) {
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    writeStdout(renderHuman(report, scanned));
    if (skippedSymlinks > 0) {
      console.error(
        `${skippedSymlinks} symbolic link(s) in the tree were not followed`,
      );
    }
  }
  return parsed.failOn === null
    ? findings.length > 0
      ? 1
      : 0
    : thresholdTripped
      ? 1
      : 0;
}
