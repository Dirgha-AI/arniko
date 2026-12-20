/**
 * `arniko install` — put Arniko's hooks and guidance into an agent harness.
 *
 * The command is a thin shell over three modules: `config.ts` decides whether a
 * document may be read, `plan.ts` decides what would change, and `apply.ts`
 * writes it. This file owns flags, output and exit codes.
 *
 * Nothing here is a permission: `--plan` changes no file, an existing user file
 * is a conflict rather than a target, and a custom scanner is not trusted until
 * a person approved that exact command with `--trust`.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  CONFIG_PATH,
  HOOK_KINDS,
  LOCK_PATH,
  TRUST_PATH,
  type AgentHost,
  type HookKind,
  type InstallConfig,
  type InstallLock,
  type InstallOptions,
  type InstallPlan,
  type InstallReport,
  type TrustStore,
} from './types.js';
import {
  ConfigError,
  approveScanner,
  emptyTrust,
  parseConfigJson,
  parseTrust,
  trustedScanners,
} from './config.js';
import { HOST_NAMES, hostLabel, resolveHost } from './hosts.js';
import { applyInstall } from './apply.js';
import { planInstall, planUninstall, readLock } from './plan.js';
import { REVIEW_VERDICTS, type ReviewVerdict } from '../review/types.js';

const FLAGS = new Set([
  'agent',
  'host',
  'plan',
  'uninstall',
  'hooks',
  'hook',
  'block-on',
  'base',
  'target',
  'backup-dir',
  'no-backup',
  'force',
  'trust',
  'format',
  'help',
  'h',
]);

interface Parsed {
  flags: Record<string, string | boolean>;
  unknown: string[];
  positional: string[];
}

function parse(argv: string[]): Parsed {
  const flags: Record<string, string | boolean> = {};
  const unknown: string[] = [];
  const positional: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === undefined) continue;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
      if (!FLAGS.has(key)) {
        unknown.push(arg);
        continue;
      }
      if (eq > 0) {
        flags[key] = arg.slice(eq + 1);
        continue;
      }
      const next = argv[index + 1];
      if (next !== undefined && !next.startsWith('-')) {
        flags[key] = next;
        index += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      const key = arg.slice(1);
      if (key !== 'h') {
        unknown.push(arg);
        continue;
      }
      flags[key] = true;
      continue;
    }
    positional.push(arg);
  }
  return { flags, unknown, positional };
}

function text(flags: Parsed['flags'], key: string): string | null {
  const value = flags[key];
  return typeof value === 'string' ? value : null;
}

const USAGE = `arniko install — install Arniko's skills, rules, permissions and MCP entry

USAGE
  arniko install --agent <host> [options]
  arniko install --agent <host> --plan
  arniko install --agent <host> --uninstall
  arniko install --trust <scanner-id>

  --agent <host>      ${HOST_NAMES.join(', ')}
  --plan              Print what would change; write nothing
  --uninstall         Remove the files and entries this host still owns
  --hooks <list>      Opt in to hooks: pre-push, agent (comma separated)
  --block-on <list>   Verdicts a hook blocks on (default: blocked)
  --base <ref>        What the hook reviews against (default: @{upstream})
  --target <dir>      The project (default: the working directory)
  --backup-dir <dir>  Where pre-change copies go (default: .arniko/backups/<stamp>)
  --no-backup         Do not copy a file before changing it
  --force             Replace a value a user edited (never a whole user file)
  --trust <id>        Approve one custom scanner from .arniko/config.json
  --format <type>     text (default) or json
  --help, -h          This text

WHAT THIS COMMAND WILL NOT DO
  It does not overwrite a file it did not create. A JSON or TOML file is merged
  by leaf path, and a leaf a user edited is reported and kept. Hooks are opt-in;
  without --hooks no git or agent hook is written. A custom scanner in the config
  is reported as untrusted until --trust approves that exact command.

EXIT CODES
  0  installed, planned, uninstalled, or approved
  1  a conflict kept one or more planned writes from happening
  2  the command could not run, or the config/arguments are invalid
`;

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function parseHooks(value: string | null): HookKind[] {
  if (value === null) return [];
  const wanted = splitList(value).map((entry) => entry.toLowerCase());
  if (wanted.includes('all')) return [...HOOK_KINDS];
  if (wanted.includes('none')) return [];
  const hooks: HookKind[] = [];
  for (const entry of wanted) {
    if (!HOOK_KINDS.includes(entry as HookKind)) {
      throw new ConfigError(
        `--hooks ${entry}: use ${HOOK_KINDS.join(', ')}, all or none`,
        [],
      );
    }
    if (!hooks.includes(entry as HookKind)) hooks.push(entry as HookKind);
  }
  return hooks;
}

function parseVerdicts(value: string | null): ReviewVerdict[] | null {
  if (value === null) return null;
  const wanted = splitList(value).map((entry) => entry.toLowerCase());
  if (wanted.includes('none')) return [];
  const verdicts: ReviewVerdict[] = [];
  for (const entry of wanted) {
    if (!REVIEW_VERDICTS.includes(entry as ReviewVerdict)) {
      throw new ConfigError(
        `--block-on ${entry}: use ${REVIEW_VERDICTS.join(', ')} or none`,
        [],
      );
    }
    if (!verdicts.includes(entry as ReviewVerdict)) verdicts.push(entry as ReviewVerdict);
  }
  return verdicts;
}

interface ConfigState {
  config: InstallConfig | null;
  issues: Array<{ path: string; message: string }>;
}

function readConfig(root: string): ConfigState {
  const path = resolve(root, CONFIG_PATH);
  if (!existsSync(path)) return { config: null, issues: [] };
  const parsed = parseConfigJson(readFileSync(path, 'utf8'));
  return parsed.ok ? { config: parsed.config, issues: [] } : { config: null, issues: parsed.issues };
}

function readTrust(root: string): TrustStore {
  const path = resolve(root, TRUST_PATH);
  if (!existsSync(path)) return emptyTrust();
  try {
    return parseTrust(JSON.parse(readFileSync(path, 'utf8')));
  } catch {
    return emptyTrust();
  }
}

function writeTrust(root: string, store: TrustStore): void {
  const path = resolve(root, TRUST_PATH);
  mkdirSync(resolve(root, '.arniko'), { recursive: true });
  writeFileSync(path, `${JSON.stringify(store, null, 2)}\n`);
}

function actionWord(plan: InstallPlan): string {
  return plan.action === 'uninstall' ? 'uninstall' : 'install';
}

function renderPlan(plan: InstallPlan, json: boolean): string {
  if (json) {
    return `${JSON.stringify(
      {
        host: plan.host,
        action: plan.action,
        root: plan.root,
        backupDir: plan.backupDir,
        hooks: plan.hooks,
        warnings: plan.warnings,
        entries: plan.entries.map((entry) => ({
          path: entry.path,
          names: entry.names,
          action: entry.action,
          format: entry.format,
          reason: entry.reason,
          backup: entry.backup ?? null,
        })),
      },
      null,
      2,
    )}\n`;
  }
  const lines: string[] = [];
  lines.push(`arniko ${actionWord(plan)} plan for ${hostLabel(plan.host)}`);
  lines.push(`  root ${plan.root}`);
  for (const entry of plan.entries) {
    const reason = entry.reason === '' ? '' : `  (${entry.reason})`;
    lines.push(`  ${entry.action.padEnd(9)} ${entry.path}${reason}`);
    if (entry.backup) lines.push(`  ${'backup'.padEnd(9)} ${entry.backup}`);
  }
  for (const warning of plan.warnings) lines.push(`  warning   ${warning}`);
  return `${lines.join('\n')}\n`;
}

function renderReport(report: InstallReport, json: boolean): string {
  if (json) {
    return `${JSON.stringify(
      {
        host: report.plan.host,
        action: report.plan.action,
        root: report.plan.root,
        created: report.created,
        updated: report.updated,
        unchanged: report.unchanged,
        skipped: report.skipped,
        deleted: report.deleted,
        backups: report.backups,
        warnings: report.plan.warnings,
        exitCode: report.exitCode,
      },
      null,
      2,
    )}\n`;
  }
  const plan = report.plan;
  const lines: string[] = [];
  lines.push(
    `arniko ${actionWord(plan)} ${hostLabel(plan.host)}: ${report.created.length} created, ${report.updated.length} updated, ${report.unchanged.length} unchanged, ${report.skipped.length} skipped, ${report.deleted.length} deleted`,
  );
  for (const path of report.created) lines.push(`  created   ${path}`);
  for (const path of report.updated) lines.push(`  updated   ${path}`);
  for (const path of report.deleted) lines.push(`  deleted   ${path}`);
  for (const path of report.skipped) lines.push(`  skipped   ${path}`);
  for (const entry of report.backups) lines.push(`  backup    ${entry.path} -> ${entry.backup}`);
  for (const warning of plan.warnings) lines.push(`  warning   ${warning}`);
  if (plan.hooks.prePush) lines.push(`  pre-push  ${plan.hooks.prePush} (opt-in)`);
  if (plan.hooks.agent) lines.push(`  agent     ${plan.hooks.agent} (opt-in)`);
  return `${lines.join('\n')}\n`;
}

/** Read the lock, so a plan and apply agree about what is owned. */
function loadLock(root: string): InstallLock {
  const path = resolve(root, LOCK_PATH);
  return readLock(existsSync(path) ? readFileSync(path, 'utf8') : null);
}

function resolveAgent(flags: Parsed['flags']): AgentHost | null {
  const name = text(flags, 'agent') ?? text(flags, 'host');
  return name === null ? null : resolveHost(name);
}

function trustCommand(root: string, id: string): number {
  const state = readConfig(root);
  if (state.issues.length > 0) {
    for (const issue of state.issues) console.error(`${issue.path}: ${issue.message}`);
    return 2;
  }
  if (state.config === null) {
    console.error(`--trust ${id}: ${CONFIG_PATH} does not exist, so there is no scanner to approve`);
    return 2;
  }
  const scanner = state.config.scanners.custom.find((entry) => entry.id === id);
  if (scanner === undefined) {
    console.error(`--trust ${id}: no custom scanner with that id is in ${CONFIG_PATH}`);
    return 2;
  }
  const store = approveScanner(readTrust(root), scanner, new Date().toISOString());
  writeTrust(root, store);
  console.log(`approved custom scanner ${id}; ${scanner.command} ${scanner.args.join(' ')}`.trimEnd());
  return 0;
}

export async function handleInstallCommand(argv: string[]): Promise<number> {
  const parsed = parse(argv);
  if (parsed.flags.help || parsed.flags.h) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (parsed.unknown.length > 0) {
    for (const flag of parsed.unknown) console.error(`Unknown option: ${flag}`);
    console.error('Run "arniko install --help" for the options this command accepts.');
    return 2;
  }
  if (parsed.positional.length > 0) {
    console.error(`arniko install takes no positional arguments; got ${parsed.positional.join(' ')}`);
    return 2;
  }

  const root = resolve(text(parsed.flags, 'target') ?? '.');
  const json = (text(parsed.flags, 'format') ?? 'text').toLowerCase() === 'json';
  if (!json && (text(parsed.flags, 'format') ?? 'text').toLowerCase() !== 'text') {
    console.error('--format takes text or json');
    return 2;
  }

  try {
    const trustId = text(parsed.flags, 'trust');
    if (trustId !== null) return trustCommand(root, trustId);

    const host = resolveAgent(parsed.flags);
    if (host === null) {
      const typed = text(parsed.flags, 'agent') ?? text(parsed.flags, 'host');
      if (typed === null) {
        console.error(`arniko install needs --agent <host>: ${HOST_NAMES.join(', ')}`);
      } else {
        console.error(`--agent ${typed}: unknown host. Supported: ${HOST_NAMES.join(', ')}`);
      }
      return 2;
    }

    const state = readConfig(root);
    if (state.issues.length > 0) {
      for (const issue of state.issues) console.error(`${issue.path}: ${issue.message}`);
      console.error(`${CONFIG_PATH} is not valid; nothing was installed`);
      return 2;
    }

    const hooks = (() => {
      const flag = text(parsed.flags, 'hooks') ?? text(parsed.flags, 'hook');
      if (flag !== null) return parseHooks(flag);
      if (state.config?.agents.hooks === undefined) return [];
      return HOOK_KINDS.filter((kind) =>
        kind === 'pre-push' ? state.config?.agents.hooks.prePush : state.config?.agents.hooks.agent,
      );
    })();

    const blockOn =
      parseVerdicts(text(parsed.flags, 'block-on')) ?? state.config?.review.blockOn ?? ['blocked'];
    const base = text(parsed.flags, 'base') ?? state.config?.review.base ?? '@{upstream}';

    const trusted = state.config === null ? { trusted: [], untrusted: [] } : trustedScanners(state.config, readTrust(root));
    const warnings: string[] = [];
    if (trusted.untrusted.length > 0) {
      warnings.push(
        `${trusted.untrusted.length} custom scanner(s) are not trusted: ${trusted.untrusted
          .map((entry) => entry.scanner.id)
          .join(', ')}; run arniko install --trust <id> to approve one`,
      );
    }

    const options: InstallOptions = {
      action: parsed.flags.uninstall === true ? 'uninstall' : 'install',
      host,
      hooks,
      blockOn,
      base,
      backup: parsed.flags['no-backup'] !== true,
      backupDir: text(parsed.flags, 'backup-dir'),
      force: parsed.flags.force === true,
    };

    const lock = loadLock(root);
    const plan =
      options.action === 'uninstall'
        ? planUninstall({ root, host, lock, options })
        : planInstall({ root, lock, options });
    plan.warnings.push(...warnings);

    if (parsed.flags.plan === true) {
      process.stdout.write(renderPlan(plan, json));
      return 0;
    }

    // An uninstall never restores an old copy: a backup exists so a person can
    // compare, not so this command can silently put a stale file back.
    const report = applyInstall({ root, plan, lock, options });
    process.stdout.write(renderReport(report, json));
    return report.exitCode;
  } catch (error) {
    if (error instanceof ConfigError) {
      console.error(error.message);
      for (const issue of error.issues) console.error(`${issue.path}: ${issue.message}`);
      return 2;
    }
    console.error(`arniko install could not run: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

/** The host names a caller may type, for tests and completion. */
export const INSTALL_HOSTS = HOST_NAMES;
