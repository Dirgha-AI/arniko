/**
 * The project config and the trust store.
 *
 * Two questions are answered here, and neither is answered by the installer:
 *
 * 1. Does `.arniko/config.json` have the shape this build reads? A misspelt
 *    `blockOn` that was silently dropped would change which verdict blocks a
 *    push, so the schema is strict and every issue names its path.
 * 2. May a custom scanner run? A scanner is a command, and a command from a file
 *    that arrived with a clone is not trusted because it is in the config. It is
 *    trusted when a person approved that exact command and arguments, which the
 *    trust store records by digest.
 */

import { z } from 'zod';
import { SEVERITIES } from '../contract/types.js';
import { digest } from '../contract/canonical.js';
import {
  AGENT_HOSTS,
  CONFIG_VERSION,
  HOOK_KINDS,
  TRUST_VERSION,
  type AgentHost,
  type CustomScanner,
  type InstallConfig,
  type TrustRecord,
  type TrustStore,
  type TrustedScanners,
} from './types.js';
import { REVIEW_VERDICTS } from '../review/types.js';

/** A scanner id is a name a receipt can cite, so it is narrow on purpose. */
const SCANNER_ID = /^[a-z][a-z0-9-]{0,63}$/;

/** A command is an executable, not a shell line: `;`, `|` and `&` invite a second command. */
const SHELL_METACHARACTERS = /[;|&`$<>\n\r]/;

export const CustomScannerSchema = z.strictObject({
  id: z.string().regex(SCANNER_ID, 'a scanner id is lower-case letters, digits and dashes'),
  command: z
    .string()
    .min(1)
    .max(4096)
    .refine((command) => !SHELL_METACHARACTERS.test(command), 'a scanner command is one executable, not a shell line'),
  args: z.array(z.string().max(4096)).max(64).default([]),
  timeoutMs: z.number().int().positive().max(3_600_000).default(300_000),
});

export const InstallConfigSchema = z.strictObject({
  version: z.literal(CONFIG_VERSION),
  review: z
    .strictObject({
      base: z.string().min(1).max(4096).default('@{upstream}'),
      blockOn: z.array(z.enum(REVIEW_VERDICTS)).min(1).default(['blocked']),
      tools: z.array(z.string().min(1).max(128)).default([
        'opengrep',
        'arniko-secrets',
        'trivy',
        'arniko-iac',
      ]),
    })
    .default({ base: '@{upstream}', blockOn: ['blocked'], tools: ['opengrep', 'arniko-secrets', 'trivy', 'arniko-iac'] }),
  agents: z
    .strictObject({
      hosts: z.array(z.enum(AGENT_HOSTS)).default([]),
      hooks: z.strictObject({ prePush: z.boolean(), agent: z.boolean() }).default({ prePush: false, agent: false }),
    })
    .default({ hosts: [], hooks: { prePush: false, agent: false } }),
  scanners: z
    .strictObject({
      custom: z.array(CustomScannerSchema).max(64).default([]),
    })
    .default({ custom: [] }),
});

export const TrustRecordSchema = z.strictObject({
  id: z.string().regex(SCANNER_ID),
  command: z.string().min(1),
  args: z.array(z.string()),
  digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  approvedAt: z.string().min(1),
});

export const TrustStoreSchema = z.strictObject({
  version: z.literal(TRUST_VERSION),
  approved: z.array(TrustRecordSchema),
});

export interface ConfigIssue {
  path: string;
  message: string;
}

export type ConfigRead =
  | { ok: true; config: InstallConfig; issues: [] }
  | { ok: false; config: null; issues: ConfigIssue[] };

export class ConfigError extends Error {
  readonly issues: ConfigIssue[];
  constructor(message: string, issues: ConfigIssue[]) {
    super(message);
    this.name = 'ConfigError';
    this.issues = issues;
  }
}

function issuesOf(error: z.ZodError): ConfigIssue[] {
  return error.issues.map((issue) => ({
    path: issue.path.length === 0 ? '(root)' : issue.path.join('.'),
    message: issue.message,
  }));
}

/** Parse a config document. Unknown keys are refused: a silent drop is a changed policy. */
export function parseConfig(value: unknown): ConfigRead {
  const parsed = InstallConfigSchema.safeParse(value);
  if (!parsed.success) return { ok: false, config: null, issues: issuesOf(parsed.error) };

  const seen = new Set<string>();
  const issues: ConfigIssue[] = [];
  const config = parsed.data as InstallConfig;
  for (const scanner of config.scanners.custom) {
    if (seen.has(scanner.id)) {
      issues.push({ path: `scanners.custom.${scanner.id}`, message: 'a scanner id appears twice' });
    }
    seen.add(scanner.id);
  }
  if (issues.length > 0) return { ok: false, config: null, issues };
  return { ok: true, config, issues: [] };
}

/** Parse the text of `.arniko/config.json`. */
export function parseConfigJson(text: string): ConfigRead {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    return {
      ok: false,
      config: null,
      issues: [{ path: '(root)', message: `not JSON: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }
  return parseConfig(value);
}

/** The config an install writes when the project has none. */
export function defaultConfig(host: AgentHost, hooks: readonly string[] = []): InstallConfig {
  return {
    version: CONFIG_VERSION,
    review: {
      base: '@{upstream}',
      blockOn: ['blocked'],
      tools: ['opengrep', 'arniko-secrets', 'trivy', 'arniko-iac'],
    },
    agents: {
      hosts: [host],
      hooks: {
        prePush: hooks.includes('pre-push'),
        agent: hooks.includes('agent'),
      },
    },
    scanners: { custom: [] },
  };
}

/** Parse `.arniko/trust.json`; a missing or malformed file approves nothing. */
export function parseTrust(value: unknown): TrustStore {
  const parsed = TrustStoreSchema.safeParse(value);
  if (parsed.success) return parsed.data;
  return { version: TRUST_VERSION, approved: [] };
}

export function emptyTrust(): TrustStore {
  return { version: TRUST_VERSION, approved: [] };
}

/** What makes one approval: the exact command a person agreed to run. */
export function scannerDigest(scanner: Pick<CustomScanner, 'id' | 'command' | 'args'>): string {
  return digest({ id: scanner.id, command: scanner.command, args: [...scanner.args] });
}

/**
 * Approve one scanner as it is written now.
 *
 * Re-approving replaces the earlier record rather than appending, so one id has
 * one command that a reader can cite.
 */
export function approveScanner(
  store: TrustStore,
  scanner: CustomScanner,
  approvedAt: string,
): TrustStore {
  const record: TrustRecord = {
    id: scanner.id,
    command: scanner.command,
    args: [...scanner.args],
    digest: scannerDigest(scanner),
    approvedAt,
  };
  return {
    version: TRUST_VERSION,
    approved: [...store.approved.filter((entry) => entry.id !== scanner.id), record].sort((a, b) =>
      a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
    ),
  };
}

/**
 * Which custom scanners may run.
 *
 * A config entry is not an approval. The trust store must hold a record whose
 * digest matches the entry as it is written now; editing the command, the
 * arguments, or reusing an id after that edit leaves the scanner untrusted.
 */
export function trustedScanners(config: InstallConfig, store: TrustStore): TrustedScanners {
  const approved = new Map(store.approved.map((record) => [record.id, record]));
  const trusted: CustomScanner[] = [];
  const untrusted: TrustedScanners['untrusted'] = [];
  for (const scanner of config.scanners.custom) {
    const record = approved.get(scanner.id);
    if (record === undefined) {
      untrusted.push({ scanner, reason: 'no approval is recorded for this id' });
      continue;
    }
    const wanted = scannerDigest(scanner);
    if (record.digest !== wanted) {
      untrusted.push({ scanner, reason: 'the approved command or arguments are not the ones in the config' });
      continue;
    }
    trusted.push(scanner);
  }
  return { trusted, untrusted };
}

/** The severity names a config may cite, re-exported so a caller does not import the contract for one list. */
export const CONFIG_SEVERITIES = SEVERITIES;

/** The hook names, re-exported for the schema printer. */
export const CONFIG_HOOKS = HOOK_KINDS;
