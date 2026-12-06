/**
 * `arniko doctor` — can this machine run a scan, and what is missing.
 *
 * `arniko version-doctor` reports version drift between the package, git and
 * the docs. It never asks whether the machine in front of the operator can
 * run anything. A first-time user who just installed Arniko had no single
 * command that answered the practical questions: is Node new enough, which
 * scanner binaries are on `PATH`, which rules would a scan use, and where
 * is the advisory database `arniko deps` reads.
 *
 * This module reuses the probes and planners a scan already uses, so the
 * doctor cannot drift from the scan it describes:
 *
 * - binary presence and version use `spawnTool`, the same no-shell spawn
 *   every adapter uses (`src/scanners/toolProcess.ts`);
 * - the install hints are the same URLs the adapters print in their
 *   `skipped` reasons (`src/scanners/opengrep.ts` and peers);
 * - the rule source line comes from `planRuleSources`/`describeRulePlan`,
 *   the planner `arniko scan` itself runs.
 *
 * Nothing here downloads, installs or writes. A missing item is a `fail`
 * check carrying the exact command that fixes it, never a stack trace.
 * Exit codes: 0 every check passed, 1 at least one failed, 2 usage.
 */

import type { ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { spawnTool } from '../scanners/toolProcess.js';
import { describeRulePlan, packLabel, planRuleSources } from '../scanners/ruleSources.js';

/** The engine requirement `package.json` declares. */
export const MIN_NODE_VERSION = '22.13.0';

export type DoctorStatus = 'pass' | 'fail';

export interface DoctorCheck {
  id: string;
  label: string;
  status: DoctorStatus;
  detail: string;
  /** The exact command or step that fixes a failed check. Absent on a pass. */
  fix?: string;
}

export interface DoctorReport {
  schema: 'arniko.doctor/1';
  node: string;
  ok: boolean;
  checks: DoctorCheck[];
}

/** One CLI scanner the default scan set shells out to, or an opt-in extra. */
interface ScannerProbe {
  tool: string;
  binary: string;
  versionArgs: readonly string[];
  fix: string;
  optional?: boolean;
}

const SCANNER_PROBES: ScannerProbe[] = [
  {
    tool: 'opengrep',
    binary: 'opengrep',
    versionArgs: ['--version'],
    fix: 'install from https://github.com/opengrep/opengrep#installation',
  },
  {
    tool: 'trufflehog',
    binary: 'trufflehog',
    versionArgs: ['--version'],
    fix: 'install from https://github.com/trufflesecurity/trufflehog',
  },
  {
    tool: 'trivy',
    binary: 'trivy',
    versionArgs: ['version'],
    fix: 'install from https://aquasecurity.github.io/trivy/',
  },
  {
    tool: 'betterleaks',
    binary: 'betterleaks',
    versionArgs: ['version'],
    fix: 'install from https://github.com/betterleaks/betterleaks#installation',
    optional: true,
  },
];

/** Everything a test needs to fake; production defaults use the real probes. */
export interface DoctorDeps {
  nodeVersion: string;
  probeVersion: (binary: string, args: readonly string[]) => Promise<string | null>;
  env: NodeJS.ProcessEnv;
  home: string;
  pathExists: (path: string) => boolean;
}

function parseVersion(text: string): [number, number, number] | null {
  const match = /v?(\d+)\.(\d+)\.(\d+)/.exec(text.trim());
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function atLeast(version: [number, number, number], minimum: [number, number, number]): boolean {
  for (let i = 0; i < 3; i += 1) {
    if (version[i]! > minimum[i]!) return true;
    if (version[i]! < minimum[i]!) return false;
  }
  return true;
}

/**
 * Runs `<binary> <args>` with no shell and reads the first output line.
 * Bounded like the availability probe: a hanging binary is a missing one.
 * Returns null when the binary cannot run or exits non-zero.
 */
export function defaultProbeVersion(binary: string, args: readonly string[]): Promise<string | null> {
  return new Promise((resolve) => {
    let settled = false;
    const settle = (value: string | null) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(value);
      }
    };
    let child: ChildProcess;
    try {
      child = spawnTool(binary, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch {
      resolve(null);
      return;
    }
    const timer = setTimeout(() => {
      child.kill();
      settle(null);
    }, 3_000);
    let text = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      text += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      text += chunk.toString('utf8');
    });
    child.on('error', () => settle(null));
    child.on('exit', (code) => {
      if (code !== 0) return settle(null);
      const first = text.split('\n').map((line) => line.trim()).find((line) => line.length > 0);
      settle(first ?? null);
    });
  });
}

export function defaultDoctorDeps(env: NodeJS.ProcessEnv = process.env): DoctorDeps {
  return {
    nodeVersion: process.version,
    probeVersion: defaultProbeVersion,
    env,
    home: homedir(),
    pathExists: existsSync,
  };
}

/** The advisory database path `arniko deps` reads and writes. */
export function advisoryDatabasePath(deps: DoctorDeps): string {
  return deps.env.ARNIKO_ADVISORY_DB || join(deps.home, '.arniko', 'advisories.sqlite');
}

export async function runDoctor(deps: DoctorDeps = defaultDoctorDeps()): Promise<DoctorReport> {
  const checks: DoctorCheck[] = [];

  const parsed = parseVersion(deps.nodeVersion);
  const minimum = parseVersion(MIN_NODE_VERSION)!;
  if (parsed && atLeast(parsed, minimum)) {
    checks.push({
      id: 'node',
      label: 'Node',
      status: 'pass',
      detail: `${deps.nodeVersion} (>= ${MIN_NODE_VERSION} required)`,
    });
  } else {
    checks.push({
      id: 'node',
      label: 'Node',
      status: 'fail',
      detail: `${deps.nodeVersion} is below the required >= ${MIN_NODE_VERSION}`,
      fix: 'Install Node 22.13 or newer from https://nodejs.org/en/download, then re-run `arniko doctor`',
    });
  }

  for (const probe of SCANNER_PROBES) {
    const version = await deps.probeVersion(probe.binary, probe.versionArgs);
    const label = probe.optional ? `${probe.tool} (optional)` : probe.tool;
    if (version !== null) {
      checks.push({ id: probe.tool, label, status: 'pass', detail: `${probe.binary} · ${version}` });
    } else {
      checks.push({
        id: probe.tool,
        label,
        status: 'fail',
        detail: `${probe.binary} not found on PATH (checked \`${probe.binary} ${probe.versionArgs.join(' ')}\`)`,
        fix: probe.fix,
      });
    }
  }

  const plan = planRuleSources({}, deps.env);
  const usage = describeRulePlan(plan);
  const operatorPaths = (deps.env.OPENGREP_RULES ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const missingPaths = operatorPaths.filter((path) => !deps.pathExists(path));
  if (missingPaths.length > 0) {
    checks.push({
      id: 'rules',
      label: 'Rule source',
      status: 'fail',
      detail: `OPENGREP_RULES names path(s) that do not exist: ${missingPaths.join(', ')}`,
      fix: 'Point OPENGREP_RULES at an existing rule file or directory, or unset it to use the shipped first-party pack',
    });
  } else if (usage.packs.length > 0) {
    checks.push({
      id: 'rules',
      label: 'Rule source',
      status: 'pass',
      detail: usage.packs.map(packLabel).join(' · '),
    });
  } else {
    checks.push({
      id: 'rules',
      label: 'Rule source',
      status: 'fail',
      detail: 'no rule source would run',
      fix: 'Unset OPENGREP_RULES to use the shipped first-party pack, or set it to an existing rule file or directory',
    });
  }
  for (const excluded of usage.excluded) {
    checks.push({
      id: `rules-excluded-${excluded.id}`,
      label: `Rule source ${excluded.id}`,
      status: 'fail',
      detail: excluded.reason,
      fix: 'Remove the source from ARNIKO_RULES_SOURCES, or accept its terms with ARNIKO_ACCEPT_RULE_TERMS',
    });
  }

  const database = advisoryDatabasePath(deps);
  if (deps.pathExists(database)) {
    checks.push({
      id: 'advisory-db',
      label: 'Advisory database',
      status: 'pass',
      detail: database,
    });
  } else {
    checks.push({
      id: 'advisory-db',
      label: 'Advisory database',
      status: 'fail',
      detail: `no database at ${database}`,
      fix: 'Run `arniko deps update` to download it, or set ARNIKO_ADVISORY_DB to an existing database file',
    });
  }

  return {
    schema: 'arniko.doctor/1',
    node: deps.nodeVersion,
    ok: checks.every((check) => check.status === 'pass'),
    checks,
  };
}

/** The human summary. One line per check; a failure carries its fix. */
export function renderDoctor(report: DoctorReport): string {
  const lines: string[] = [`arniko doctor — node ${report.node}`];
  for (const check of report.checks) {
    const mark = check.status === 'pass' ? 'ok  ' : 'FAIL';
    lines.push(`${mark} ${check.label} — ${check.detail}`);
    if (check.status === 'fail' && check.fix) lines.push(`     fix: ${check.fix}`);
  }
  const failed = report.checks.filter((check) => check.status === 'fail').length;
  lines.push(
    failed === 0
      ? 'doctor: ready — every check passed'
      : `doctor: not ready — ${failed} check(s) failed; apply the fix lines above`,
  );
  return lines.join('\n');
}

export const DOCTOR_HELP = `arniko doctor — check Node, scanner binaries, rule source and advisory DB

USAGE:
  arniko doctor [--json]

EXAMPLES:
  arniko doctor
  arniko doctor --json

Exit codes: 0 every check passed, 1 at least one failed, 2 usage.
`;

export async function handleDoctorCommand(argv: string[]): Promise<number> {
  let json = false;
  for (const arg of argv) {
    if (arg === '--json') {
      json = true;
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(DOCTOR_HELP);
      return 0;
    } else {
      process.stderr.write(`arniko doctor: unknown option '${arg}'\n`);
      process.stderr.write(`Run "arniko doctor --help" for the options this command accepts.\n`);
      return 2;
    }
  }
  const report = await runDoctor();
  if (json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(`${renderDoctor(report)}\n`);
  }
  return report.ok ? 0 : 1;
}
