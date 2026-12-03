/**
 * The vocabulary `arniko install` shares.
 *
 * An installation is a set of files this command owns in a project, recorded in
 * one lock file so a second run can tell "I wrote that" from "the user wrote
 * that". Every type here exists to keep those two apart: a plan entry is an
 * intention, a lock record is a claim of ownership, and a conflict is a place
 * where the claim does not hold.
 */

import type { ReviewVerdict } from '../review/types.js';

/** The lock file's own version. A reader keys on this string. */
export const INSTALL_VERSION = 'arniko.install/1';

/** The project config's version. */
export const CONFIG_VERSION = 'arniko.config/1';

/** The trust store's version. */
export const TRUST_VERSION = 'arniko.trust/1';

/** Where the lock, config, trust file and generated hooks live. */
export const STATE_DIR = '.arniko';
export const LOCK_PATH = `${STATE_DIR}/install.lock.json`;
export const CONFIG_PATH = `${STATE_DIR}/config.json`;
export const TRUST_PATH = `${STATE_DIR}/trust.json`;
export const RECEIPTS_DIR = `${STATE_DIR}/receipts`;
export const HOOKS_DIR = `${STATE_DIR}/hooks`;
export const BACKUPS_DIR = `${STATE_DIR}/backups`;

/** The agent harnesses this command knows. */
export const AGENT_HOSTS = ['claude-code', 'codex', 'cursor', 'opencode'] as const;
export type AgentHost = (typeof AGENT_HOSTS)[number];

/** The two hooks a project can opt into. */
export const HOOK_KINDS = ['pre-push', 'agent'] as const;
export type HookKind = (typeof HOOK_KINDS)[number];

/** The artifacts an installation places. */
export const ARTIFACT_KINDS = ['skill', 'rules', 'permissions', 'mcp', 'config', 'hook'] as const;
export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

/** A file's serialisation. Text files are created whole; the others are merged. */
export type FileFormat = 'text' | 'json' | 'toml';

/** One thing an installation wants to exist, before it is compared with the tree. */
export interface PlannedArtifact {
  /** Project-relative, POSIX separators. */
  path: string;
  kind: ArtifactKind;
  /** A name a report prints, e.g. `skill:arniko-review`. */
  name: string;
  format: FileFormat;
  /** Set for `text`. */
  content?: string;
  /** Set for `json` and `toml`: top-level keys this artifact owns. */
  patch?: Record<string, unknown>;
  /** Generated files (hooks) must stay executable where the platform has modes. */
  executable?: boolean;
}

export type PlanAction = 'create' | 'update' | 'unchanged' | 'conflict' | 'remove' | 'delete';

/** One line a plan prints and one thing apply performs. */
export interface PlanEntry {
  path: string;
  names: string[];
  format: FileFormat;
  action: PlanAction;
  /** Why a conflict or removal is named. Empty for a plain write. */
  reason: string;
  /** The exact value that will be written, when the entry writes one. */
  content?: string;
  /** The merged document, when the entry writes a JSON or TOML file. */
  document?: unknown;
  /** Set when the entry removes keys rather than a whole file. */
  removePaths?: string[];
  /** Where the pre-change copy goes, for an update. */
  backup?: string;
  /** For a merged file: the leaves this command now owns, and their values. */
  owned?: Record<string, unknown>;
  /** For generated hooks: the file should be executable where modes exist. */
  executable?: boolean;
}

export interface InstallPlan {
  host: AgentHost;
  root: string;
  action: 'install' | 'uninstall';
  entries: PlanEntry[];
  /** Non-fatal statements a reader needs to interpret the plan. */
  warnings: string[];
  backupDir: string | null;
  hooks: { prePush: string | null; agent: string | null };
}

export interface InstallReport {
  plan: InstallPlan;
  created: string[];
  updated: string[];
  unchanged: string[];
  skipped: string[];
  deleted: string[];
  backups: Array<{ path: string; backup: string }>;
  exitCode: number;
}

/** What one file's ownership looks like, as written to the lock. */
export interface LockFileRecord {
  kind: 'text' | 'merge';
  /** True when the file did not exist before Arniko wrote it. */
  created: boolean;
  /** For text: the digest of the content this command wrote. */
  digest?: string;
  /** For merge: the paths and values this command wrote. */
  owned?: Record<string, unknown>;
  /** The backup taken before the last modification, project-relative. */
  backup?: string;
}

export interface LockHostRecord {
  files: Record<string, LockFileRecord>;
}

export interface InstallLock {
  version: typeof INSTALL_VERSION;
  hosts: Record<string, LockHostRecord>;
}

/** The subset of config the installer reads. */
export interface InstallConfig {
  version: typeof CONFIG_VERSION;
  review: {
    base: string;
    blockOn: ReviewVerdict[];
    tools: string[];
  };
  agents: {
    hosts: AgentHost[];
    hooks: { prePush: boolean; agent: boolean };
  };
  scanners: {
    custom: CustomScanner[];
  };
}

export interface CustomScanner {
  id: string;
  command: string;
  args: string[];
  timeoutMs: number;
}

export interface TrustRecord {
  id: string;
  command: string;
  args: string[];
  /** Digest of id, command and args: approving one command does not approve a swapped one. */
  digest: string;
  approvedAt: string;
}

export interface TrustStore {
  version: typeof TRUST_VERSION;
  approved: TrustRecord[];
}

export interface TrustedScanners {
  trusted: CustomScanner[];
  /** A custom scanner whose entry has no matching approval. */
  untrusted: Array<{ scanner: CustomScanner; reason: string }>;
}

export interface InstallOptions {
  action: 'install' | 'uninstall';
  host: AgentHost;
  hooks: HookKind[];
  blockOn: ReviewVerdict[];
  /** What the generated hook reviews against. */
  base: string;
  backup: boolean;
  backupDir: string | null;
  force: boolean;
  /** Injected so a test can pin the backup timestamp. */
  stamp?: string;
}
