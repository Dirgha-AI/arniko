/**
 * `arniko policy` — the declarative gate, and the baseline it compares against.
 *
 * Two subcommands, and the exit code is the contract a pipeline reads:
 *
 *     arniko policy check --findings report.json [--policy policy.json]
 *                         [--baseline accepted.json] [--ignore ignore.json]
 *                         [--feeds-cache <dir>] [--json] [--now <iso>]
 *
 *     arniko policy baseline --findings report.json --out accepted.json
 *                            --reason "legacy admin path"
 *
 * Exit codes for both, documented in `docs/policy.md` and in `--help`:
 *
 *   0  pass / written
 *   1  a policy gate tripped (check only)
 *   2  the command could not run: unreadable findings, policy, baseline,
 *      ignore file, or a snapshot the policy requires and did not get
 *
 * `2` is fail-closed. A policy that could not be read is not satisfied, and a
 * build that treats it as a pass is the false-clean this command exists to
 * prevent.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import type { ContractDocument, ContractFinding } from '../contract/types.js';
import { FINDING_STATES, SEVERITIES } from '../contract/types.js';
import { parseBaseline, serializeBaseline } from '../contract/baseline.js';
import { feedCacheDir, readCatalog } from '../feeds/index.js';
import { baselineFromFindings } from './baseline.js';
import { evaluatePolicy, parsePolicy } from './engine.js';
import { parseIgnore } from './ignore.js';
import type { Policy, PolicyDecision } from './types.js';
import { POLICY_EXIT } from './types.js';

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const GREEN = '\x1b[32m';
const RESET = '\x1b[0m';

/** A failure the command reports with exit 2: nothing was decided. */
class PolicyCliError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyCliError';
  }
}

interface CheckFlags {
  findings: string | null;
  policy: string | null;
  baseline: string | null;
  ignore: string | null;
  feedsCache: string | null;
  json: boolean;
  now: string | null;
  help: boolean;
}

interface BaselineFlags {
  findings: string | null;
  out: string | null;
  reason: string | null;
  acceptedBy: string | null;
  expires: string | null;
  now: string | null;
  help: boolean;
}

const CHECK_FLAGS = new Set(['findings', 'policy', 'baseline', 'ignore', 'feeds-cache', 'json', 'now', 'help']);
const BASELINE_FLAGS = new Set(['findings', 'out', 'reason', 'accepted-by', 'expires', 'now', 'help']);

function parseFlags(argv: string[], known: Set<string>): { values: Map<string, string | true> } {
  const values = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (!arg.startsWith('-')) throw new PolicyCliError(`unexpected argument: ${arg}`);
    const key = arg.replace(/^--?/, '');
    if (!known.has(key)) throw new PolicyCliError(`unknown option: ${arg}`);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('-')) {
      values.set(key, next);
      i += 1;
    } else {
      values.set(key, true);
    }
  }
  return { values };
}

function str(values: Map<string, string | true>, key: string): string | null {
  const value = values.get(key);
  return typeof value === 'string' ? value : null;
}

function flag(values: Map<string, string | true>, key: string): boolean {
  return values.get(key) === true;
}

function instant(text: string | null, what: string): Date {
  if (text === null) return new Date();
  const parsed = Date.parse(text);
  if (Number.isNaN(parsed)) throw new PolicyCliError(`${what}: ${JSON.stringify(text)} is not a date`);
  return new Date(parsed);
}

/**
 * Reads a findings file.
 *
 * Either a contract document (`{ findings: [...] }`) or a bare array is
 * accepted, because a policy check is often pointed at a filtered or archived
 * list. Each entry is checked for the fields this command reads; the rest of a
 * contract finding is passed through untouched.
 */
function readFindings(path: string): ContractFinding[] {
  let text: string;
  try {
    text = readFileSync(resolve(path), 'utf8');
  } catch (error) {
    throw new PolicyCliError(`the findings at ${path} cannot be read: ${(error as Error).message}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new PolicyCliError(`the findings at ${path} are not JSON: ${(error as Error).message}`);
  }
  const list = Array.isArray(raw)
    ? raw
    : raw !== null && typeof raw === 'object' && Array.isArray((raw as { findings?: unknown }).findings)
      ? ((raw as { findings: unknown[] }).findings)
      : null;
  if (list === null) throw new PolicyCliError(`the findings at ${path} are neither an array nor a document with a findings array`);

  const issues: string[] = [];
  const findings: ContractFinding[] = [];
  for (const [index, value] of list.entries()) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      issues.push(`findings/${index}: not an object`);
      continue;
    }
    const finding = value as Record<string, unknown>;
    for (const field of ['id', 'scanner', 'title'] as const) {
      if (typeof finding[field] !== 'string' || (finding[field] as string).length === 0) {
        issues.push(`findings/${index}/${field}: required`);
      }
    }
    if (!SEVERITIES.includes(finding.severity as (typeof SEVERITIES)[number])) {
      issues.push(`findings/${index}/severity: ${JSON.stringify(finding.severity)} is not one of ${SEVERITIES.join(', ')}`);
    }
    if (!FINDING_STATES.includes(finding.state as (typeof FINDING_STATES)[number])) {
      issues.push(`findings/${index}/state: ${JSON.stringify(finding.state)} is not one of ${FINDING_STATES.join(', ')}`);
    }
    findings.push(value as ContractFinding);
  }
  if (issues.length > 0) {
    throw new PolicyCliError(`the findings at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
  }
  return findings;
}

function documentOf(findings: ContractFinding[]): ContractDocument {
  // The engine reads findings only. A full contract document validates against
  // the schema in `arniko scan`; here the list is the input and the rest of the
  // document would be dead weight a caller has to produce.
  return { findings } as ContractDocument;
}

function readPolicy(path: string): Policy {
  try {
    return parsePolicy(readFileSync(resolve(path), 'utf8'), path);
  } catch (error) {
    if (error instanceof PolicyCliError) throw error;
    throw new PolicyCliError(error instanceof Error ? error.message : String(error));
  }
}

function readBaselineFile(path: string): ReturnType<typeof parseBaseline> {
  try {
    return parseBaseline(readFileSync(resolve(path), 'utf8'), path);
  } catch (error) {
    throw new PolicyCliError(error instanceof Error ? error.message : String(error));
  }
}

function readIgnoreFile(path: string): ReturnType<typeof parseIgnore> {
  try {
    return parseIgnore(readFileSync(resolve(path), 'utf8'), path);
  } catch (error) {
    throw new PolicyCliError(error instanceof Error ? error.message : String(error));
  }
}

function snapshotLine(decision: PolicyDecision): string {
  return decision.snapshots
    .map((snapshot) => {
      const age = snapshot.ageHours === null ? 'no snapshot' : `${snapshot.ageHours}h`;
      const state = snapshot.fresh ? snapshot.state : `${snapshot.state.toUpperCase()}`;
      return `${snapshot.feed} ${state} ${age}${snapshot.required ? ' required' : ''}`;
    })
    .join(', ');
}

function printDecision(decision: PolicyDecision): void {
  const colour = decision.outcome === 'pass' ? GREEN : decision.outcome === 'violation' ? RED : YELLOW;
  console.log(
    `${BOLD}policy check${RESET} ${DIM}${decision.policyPath ?? '(no policy file)'}${RESET} ${DIM}at ${decision.evaluatedAt}${RESET}`
  );
  const counts = decision.counts;
  console.log(
    `findings ${counts.findings}: ${counts.suppressed} suppressed, ${counts.ignored} ignored, ${counts.actionable} actionable ` +
      `(${counts.known} known, ${counts.new} new)`
  );
  console.log(`snapshots: ${snapshotLine(decision)}`);
  if (decision.baseline) {
    console.log(
      `${DIM}baseline ${decision.baseline.path}: ${decision.baseline.entries} entries, ${decision.baseline.known.length} known, ` +
        `${decision.baseline.new.length} new, ${decision.baseline.expired.length} expired, ${decision.baseline.unmatched.length} unmatched${RESET}`
    );
  }
  for (const warning of decision.warnings) console.log(`${YELLOW}warning:${RESET} ${warning}`);
  for (const error of decision.errors) console.log(`${RED}error (${error.code}):${RESET} ${error.detail}`);

  const priority = decision.prioritized.slice(0, 5);
  if (priority.length > 0) {
    console.log(`${BOLD}priority${RESET}`);
    for (const finding of priority) {
      const where = finding.file ? `${finding.file}${finding.line === null ? '' : `:${finding.line}`}` : '(no location)';
      console.log(
        `  ${finding.sla} ${finding.score.toFixed(2)} ${finding.severity} ${finding.state} ${finding.scanner} ` +
          `${finding.rule ?? finding.title} ${where} ${DIM}[${finding.exploitation.band}] ${finding.exploitation.evidence}${RESET}`
      );
    }
  }

  if (decision.violations.length > 0) {
    console.log(`${RED}${BOLD}violations (${decision.violations.length})${RESET}`);
    for (const violation of decision.violations) {
      const where = violation.file ? `${violation.file}${violation.line === null ? '' : `:${violation.line}`}` : '(no location)';
      console.log(`  ${violation.code} ${violation.findingId} ${violation.severity} ${violation.state} ${where}: ${violation.detail}`);
    }
  }
  console.log(`${colour}${BOLD}${decision.outcome}${RESET} ${DIM}(exit ${decision.exitCode})${RESET}`);
}

function checkHelp(): void {
  console.log(`
${BOLD}arniko policy${RESET} — the declarative gate over a findings document

${BOLD}USAGE:${RESET}
  arniko policy check --findings <file> [--policy <file>] [--baseline <file>]
                      [--ignore <file>] [--feeds-cache <dir>] [--json] [--now <iso>]
  arniko policy baseline --findings <file> --out <file> --reason <text>
                         [--expires <iso>] [--accepted-by <name>] [--now <iso>]

${BOLD}CHECK${RESET}
  Judges one findings document. \`--findings\` is a contract document or a bare
  array. The policy, baseline and ignore file are each optional; a path written
  in the policy is used when the flag is absent, and a flag overrides it.

  A policy can require a fresh exploit snapshot (\`requireFreshSnapshots\`). A
  required feed that is absent or stale is an error (exit 2), never a pass.

${BOLD}BASELINE${RESET}
  Writes the document's actionable findings as accepted entries, with the reason
  on every one. \`check --baseline\` then calls those known and everything else new.

${BOLD}EXIT CODES${RESET}
  0  pass: every gate was evaluated and none tripped (or the baseline was written)
  1  a gate tripped: a finding crossed maxSeverity, a failOn rule or the new-only gate
  2  the command could not run: bad flags, an unreadable findings/policy/baseline/
     ignore file, or a snapshot the policy requires and did not get
`);
}

async function runCheck(argv: string[]): Promise<number> {
  let flags: CheckFlags;
  try {
    const { values } = parseFlags(argv, CHECK_FLAGS);
    flags = {
      findings: str(values, 'findings'),
      policy: str(values, 'policy'),
      baseline: str(values, 'baseline'),
      ignore: str(values, 'ignore'),
      feedsCache: str(values, 'feeds-cache'),
      json: flag(values, 'json'),
      now: str(values, 'now'),
      help: flag(values, 'help'),
    };
  } catch (error) {
    console.error(`${RED}${error instanceof Error ? error.message : String(error)}${RESET}`);
    console.error(`Run "arniko policy --help" for the options this command accepts.`);
    return POLICY_EXIT.error;
  }
  if (flags.help) {
    checkHelp();
    return POLICY_EXIT.pass;
  }

  try {
    if (flags.findings === null) throw new PolicyCliError('--findings is required: there is nothing to judge without a document');
    const now = instant(flags.now, '--now');
    const findings = readFindings(flags.findings);
    const policy = flags.policy === null ? null : readPolicy(flags.policy);

    // A path in the policy is relative to the policy file, because a policy and
    // the baseline it names are kept together. A flag is relative to the caller.
    const policyDir = flags.policy === null ? process.cwd() : dirname(resolve(flags.policy));
    const resolvePolicyPath = (flagPath: string | null, policyPath: string | null | undefined): string | null => {
      if (flagPath !== null) return flagPath;
      if (!policyPath) return null;
      return isAbsolute(policyPath) ? policyPath : join(policyDir, policyPath);
    };

    const baselinePath = resolvePolicyPath(flags.baseline, policy?.baseline);
    const ignorePath = resolvePolicyPath(flags.ignore, policy?.ignore);

    const baseline = baselinePath === null ? null : { baseline: readBaselineFile(baselinePath), path: baselinePath };
    const ignore = ignorePath === null ? null : { ignore: readIgnoreFile(ignorePath), path: ignorePath };

    // The snapshot is read only when asked for: a check that silently read the
    // install's cache would answer differently on two machines.
    const catalog =
      flags.feedsCache !== null
        ? readCatalog({ dir: flags.feedsCache })
        : (policy?.requireFreshSnapshots.length ?? 0) > 0
          ? readCatalog({ dir: feedCacheDir() })
          : null;

    const decision = evaluatePolicy({
      document: documentOf(findings),
      policy,
      policyPath: flags.policy,
      baseline,
      ignore,
      catalog,
      now,
    });

    if (flags.json) console.log(JSON.stringify(decision, null, 2));
    else printDecision(decision);
    return decision.exitCode;
  } catch (error) {
    console.error(`${RED}arniko policy check could not run: ${error instanceof Error ? error.message : String(error)}${RESET}`);
    return POLICY_EXIT.error;
  }
}

/** The `baseline` subcommand. */
async function runBaseline(argv: string[]): Promise<number> {
  let flags: BaselineFlags;
  try {
    const { values } = parseFlags(argv, BASELINE_FLAGS);
    flags = {
      findings: str(values, 'findings'),
      out: str(values, 'out'),
      reason: str(values, 'reason'),
      acceptedBy: str(values, 'accepted-by'),
      expires: str(values, 'expires'),
      now: str(values, 'now'),
      help: flag(values, 'help'),
    };
  } catch (error) {
    console.error(`${RED}${error instanceof Error ? error.message : String(error)}${RESET}`);
    console.error(`Run "arniko policy --help" for the options this command accepts.`);
    return POLICY_EXIT.error;
  }
  if (flags.help) {
    checkHelp();
    return POLICY_EXIT.pass;
  }
  try {
    if (flags.findings === null) throw new PolicyCliError('--findings is required');
    if (flags.out === null) throw new PolicyCliError('--out is required: a baseline nobody can point at is not one');
    if (flags.reason === null || flags.reason.trim().length === 0) {
      throw new PolicyCliError('--reason is required: an acceptance has a reason or it is not one');
    }
    const now = instant(flags.now, '--now');
    const expires = flags.expires === null ? null : instant(flags.expires, '--expires');
    const findings = readFindings(flags.findings);
    const baseline = baselineFromFindings(findings, {
      reason: flags.reason,
      acceptedBy: flags.acceptedBy,
      now,
      expires,
    });
    writeFileSync(resolve(flags.out), serializeBaseline(baseline), 'utf8');
    console.log(
      `${GREEN}baseline written${RESET} ${DIM}${flags.out}: ${baseline.entries.length} ${
        baseline.entries.length === 1 ? 'entry' : 'entries'
      }${expires ? `, expiring ${expires.toISOString()}` : ''}${RESET}`
    );
    return POLICY_EXIT.pass;
  } catch (error) {
    console.error(`${RED}arniko policy baseline could not run: ${error instanceof Error ? error.message : String(error)}${RESET}`);
    return POLICY_EXIT.error;
  }
}

export async function handlePolicyCommand(argv: string[]): Promise<number> {
  const [subcommand, ...rest] = argv;
  switch (subcommand) {
    case undefined:
    case '--help':
    case '-h':
    case 'help':
      checkHelp();
      return POLICY_EXIT.pass;
    case 'check':
      return runCheck(rest);
    case 'baseline':
      return runBaseline(rest);
    default:
      // A leading dash is a mistyped flag, not a subcommand: name it the way
      // every other command's parser does, so a script can match one wording.
      console.error(
        subcommand.startsWith('-')
          ? `${RED}unknown option: ${subcommand}${RESET}`
          : `${RED}unknown subcommand: ${subcommand}${RESET}`,
      );
      checkHelp();
      return POLICY_EXIT.error;
  }
}
