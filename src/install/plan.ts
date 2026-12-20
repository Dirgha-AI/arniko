/**
 * Comparing an installation with the tree it would land in.
 *
 * A plan is the answer to "what would change?", and it is computed without
 * writing anything. Three rules produce every line:
 *
 * 1. A file this command did not create is never overwritten as a whole. A text
 *    artifact that collides with a user's file is a conflict.
 * 2. A JSON or TOML file is merged by leaf path. A leaf is replaced only when it
 *    is absent, already holds the value this command wrote (recorded in the
 *    lock), or `--force` says a person decided otherwise.
 * 3. A re-run that would change nothing is `unchanged`, and apply leaves the
 *    file, its mtime and its backup alone.
 */

import { existsSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { canonicalJson, digest } from '../contract/canonical.js';
import { parse as parseToml, stringify as stringifyToml } from 'smol-toml';
import {
  BACKUPS_DIR,
  CONFIG_PATH,
  INSTALL_VERSION,
  LOCK_PATH,
  type AgentHost,
  type FileFormat,
  type InstallLock,
  type InstallOptions,
  type InstallPlan,
  type LockFileRecord,
  type PlanEntry,
  type PlannedArtifact,
  type PlanAction,
} from './types.js';
import { hostArtifacts, type HostArtifacts } from './hosts.js';
import { AGENT_RUNNER, PRE_PUSH_RUNNER } from './hooks.js';
import { defaultConfig } from './config.js';

export class PlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PlanError';
  }
}

/** Project-relative, POSIX separators, whether the artifact was written either way. */
export function projectPath(root: string, path: string): string {
  if (!isAbsolute(path)) return path.replaceAll('\\', '/');
  return relative(root, path).replaceAll(sep, '/');
}

function absolute(root: string, path: string): string {
  return resolve(root, ...path.split('/'));
}

function readText(path: string): string | null {
  if (!existsSync(path)) return null;
  return readFileSync(path, 'utf8');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === undefined || b === undefined) return a === b;
  return canonicalJson(a) === canonicalJson(b);
}

/** Every leaf of a patch, as dotted paths. Arrays are leaves. */
export function flattenPatch(patch: Record<string, unknown>, prefix = ''): Map<string, unknown> {
  const leaves = new Map<string, unknown>();
  for (const [key, value] of Object.entries(patch)) {
    const path = prefix === '' ? key : `${prefix}.${key}`;
    if (isPlainObject(value)) {
      for (const [child, leaf] of flattenPatch(value, path)) leaves.set(child, leaf);
    } else {
      leaves.set(path, value);
    }
  }
  return leaves;
}

function splitPath(path: string): string[] {
  return path.split('.');
}

export function getAt(document: unknown, path: string): unknown {
  let cursor: unknown = document;
  for (const key of splitPath(path)) {
    if (!isPlainObject(cursor) || !(key in cursor)) return undefined;
    cursor = cursor[key];
  }
  return cursor;
}

function setAt(document: Record<string, unknown>, path: string, value: unknown): void {
  const keys = splitPath(path);
  let cursor: Record<string, unknown> = document;
  for (let index = 0; index < keys.length - 1; index += 1) {
    const key = keys[index] ?? '';
    const next = cursor[key];
    if (!isPlainObject(next)) cursor[key] = {};
    cursor = cursor[key] as Record<string, unknown>;
  }
  const last = keys[keys.length - 1] ?? '';
  cursor[last] = value;
}

function deleteAt(document: Record<string, unknown>, path: string): void {
  const keys = splitPath(path);
  const parents: Array<Record<string, unknown>> = [document];
  let cursor: unknown = document;
  for (let index = 0; index < keys.length - 1; index += 1) {
    const key = keys[index] ?? '';
    if (!isPlainObject(cursor) || !(key in cursor)) return;
    cursor = cursor[key];
    if (isPlainObject(cursor)) parents.push(cursor);
  }
  const last = keys[keys.length - 1] ?? '';
  if (!isPlainObject(cursor)) return;
  delete cursor[last];
  // An object that only held an owned leaf is removed with it, so uninstalling
  // `hooks.PreToolUse` does not leave an empty `hooks: {}` behind.
  for (let index = parents.length - 1; index > 0; index -= 1) {
    const parent = parents[index];
    const key = keys[index - 1] ?? '';
    if (parent && Object.keys(parent).length === 0 && isPlainObject(parents[index - 1])) {
      delete parents[index - 1]?.[key];
    }
  }
}

function mergePatch(
  target: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...target };
  for (const [key, value] of Object.entries(patch)) {
    if (isPlainObject(value) && isPlainObject(merged[key])) {
      merged[key] = mergePatch(merged[key] as Record<string, unknown>, value);
    } else {
      merged[key] = value;
    }
  }
  return merged;
}

function aggregate(artifacts: PlannedArtifact[], root: string): Array<PlannedArtifact & { names: string[] }> {
  const byPath = new Map<string, PlannedArtifact & { names: string[] }>();
  for (const artifact of artifacts) {
    const path = projectPath(root, artifact.path);
    const existing = byPath.get(path);
    if (existing === undefined) {
      byPath.set(path, { ...artifact, path, names: [artifact.name] });
      continue;
    }
    if (existing.format !== artifact.format) {
      throw new PlanError(`${path}: two artifacts ask for different formats (${existing.format}, ${artifact.format})`);
    }
    existing.names = [...new Set([...existing.names, artifact.name])];
    if (existing.content !== undefined && artifact.content !== undefined) {
      if (existing.content !== artifact.content) {
        throw new PlanError(`${path}: two text artifacts disagree about the content`);
      }
    } else if (existing.patch !== undefined && artifact.patch !== undefined) {
      existing.patch = mergePatch(existing.patch, artifact.patch);
    } else if (artifact.content !== undefined || artifact.patch !== undefined) {
      throw new PlanError(`${path}: a text artifact and a merged artifact share one file`);
    }
    existing.executable = existing.executable === true || artifact.executable === true;
  }
  return [...byPath.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Remove every leaf this command owns, leaving a user's edits in place. */
function stripOwned(
  document: Record<string, unknown>,
  owned: Record<string, unknown>,
  force: boolean,
): { working: Record<string, unknown>; changed: boolean; kept: string[] } {
  const working = structuredClone(document);
  const kept: string[] = [];
  let changed = false;
  for (const [leaf, value] of Object.entries(owned)) {
    const current = getAt(working, leaf);
    if (current === undefined) continue;
    if (Array.isArray(current) && Array.isArray(value)) {
      const remaining = current.filter((item) => !value.some((entry) => deepEqual(entry, item)));
      if (remaining.length === current.length) continue;
      if (remaining.length === 0) {
        deleteAt(working, leaf);
      } else {
        setAt(working, leaf, remaining);
      }
      changed = true;
      continue;
    }
    if (force || deepEqual(current, value)) {
      deleteAt(working, leaf);
      changed = true;
    } else {
      kept.push(leaf);
    }
  }
  return { working, changed, kept };
}

function parseDocument(text: string, format: 'json' | 'toml'): Record<string, unknown> {
  if (format === 'json') {
    const value: unknown = JSON.parse(text);
    if (!isPlainObject(value)) throw new PlanError('the file does not hold a JSON object');
    return value;
  }
  const value: unknown = parseToml(text);
  if (!isPlainObject(value)) throw new PlanError('the file does not hold a TOML table');
  return value;
}

export function serialize(document: unknown, format: Exclude<FileFormat, 'text'>): string {
  if (format === 'json') return `${JSON.stringify(document, null, 2)}\n`;
  return `${stringifyToml(document as Record<string, unknown>)}`;
}

function backupPathFor(backupDir: string | null, path: string): string | null {
  if (backupDir === null) return null;
  // A hook outside the project (a custom hooks dir) is backed up under a name
  // that keeps its path, rather than at a location outside the backup root.
  return `${backupDir}/${path.replaceAll('../', '_up_/')}`;
}

/** A filesystem-safe timestamp for one install run. */
export function stamp(now = new Date()): string {
  return now.toISOString().replace(/[:.]/g, '-');
}

function mergedEntry(input: {
  path: string;
  format: 'json' | 'toml';
  names: string[];
  patch: Record<string, unknown>;
  existing: string | null;
  record: LockFileRecord | undefined;
  force: boolean;
  backup: string | null;
  executable: boolean;
}): PlanEntry {
  const { path, format, names, patch, existing, record, force } = input;
  if (existing === null) {
    const document = mergePatch({}, patch);
    return {
      path,
      names,
      format,
      action: 'create',
      reason: '',
      document,
      content: serialize(document, format),
      owned: Object.fromEntries(flattenPatch(patch)),
      ...(input.executable ? { executable: true } : {}),
    };
  }

  let document: Record<string, unknown>;
  try {
    document = parseDocument(existing, format);
  } catch (error) {
    return {
      path,
      names,
      format,
      action: 'conflict',
      reason: `the existing file could not be read: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  const wanted = flattenPatch(patch);
  const owned = record?.owned ?? {};
  const working = structuredClone(document);
  const skipped: string[] = [];
  const nextOwned: Record<string, unknown> = {};
  let changed = false;

  for (const [leaf, value] of wanted) {
    const current = getAt(working, leaf);
    const prior = owned[leaf];
    if (current === undefined) {
      setAt(working, leaf, value);
      nextOwned[leaf] = value;
      changed = true;
      continue;
    }
    // A permission allowlist is an array, and a user's entries and Arniko's are
    // not alternatives: the installation appends only the entries that are
    // missing and records which ones it added, so uninstall can take them out.
    if (Array.isArray(value) && Array.isArray(current)) {
      const added = value.filter((item) => !current.some((entry) => deepEqual(entry, item)));
      if (added.length > 0) {
        setAt(working, leaf, [...current, ...added]);
        nextOwned[leaf] = added;
        changed = true;
      } else {
        const priorItems = Array.isArray(prior) ? prior : [];
        const retained = priorItems.filter((item) => current.some((entry) => deepEqual(entry, item)));
        if (retained.length > 0) nextOwned[leaf] = retained;
      }
      continue;
    }
    if (deepEqual(current, value)) {
      // A value the user already had is not an installation, so uninstall must
      // not remove it. A value this command wrote earlier stays owned.
      if (prior !== undefined) nextOwned[leaf] = value;
      continue;
    }
    if (force || (prior !== undefined && deepEqual(current, prior))) {
      setAt(working, leaf, value);
      nextOwned[leaf] = value;
      changed = true;
      continue;
    }
    skipped.push(leaf);
  }

  // A leaf this command owned and no longer wants is removed, provided the user
  // has not edited it. An edited leaf stays and is named.
  for (const leaf of Object.keys(owned)) {
    if (wanted.has(leaf)) continue;
    const current = getAt(working, leaf);
    if (current === undefined) continue;
    const prior = owned[leaf];
    if (Array.isArray(current) && Array.isArray(prior)) {
      const remaining = current.filter((item) => !prior.some((entry) => deepEqual(entry, item)));
      if (remaining.length === current.length) continue;
      if (force || remaining.length === 0) {
        deleteAt(working, leaf);
      } else {
        setAt(working, leaf, remaining);
      }
      changed = true;
      continue;
    }
    if (force || deepEqual(current, prior)) {
      deleteAt(working, leaf);
      changed = true;
    } else {
      skipped.push(leaf);
    }
  }

  const reason =
    skipped.length > 0
      ? `kept the user's value at ${skipped.join(', ')}; run arniko install --force to replace it`
      : '';
  if (!changed) {
    return {
      path,
      names,
      format,
      action: skipped.length > 0 ? 'conflict' : 'unchanged',
      reason,
      ...(skipped.length > 0 ? { content: existing } : {}),
    };
  }
  return {
    path,
    names,
    format,
    action: 'update',
    reason,
    document: working,
    content: serialize(working, format),
    owned: nextOwned,
    ...(input.backup ? { backup: input.backup } : {}),
    ...(input.executable ? { executable: true } : {}),
  };
}

export interface InstallPlanInput {
  root: string;
  options: InstallOptions;
  lock: InstallLock;
  /** Injected for a test that wants to look at a host's artifacts without a host. */
  artifacts?: HostArtifacts;
}

/** Compute the install plan for one host. Nothing is written. */
export function planInstall(input: InstallPlanInput): InstallPlan {
  const { root, options, lock } = input;
  const gitHooksDir = findGitHooks(root);
  const { artifacts, warnings } = input.artifacts ?? hostArtifacts(options.host, {
    base: options.base,
    blockOn: options.blockOn,
    hooks: options.hooks,
    gitHooksDir,
  });

  const configArtifact: PlannedArtifact = {
    path: CONFIG_PATH,
    kind: 'config',
    name: 'config:arniko',
    format: 'text',
    content: `${JSON.stringify(defaultConfig(options.host, options.hooks), null, 2)}\n`,
  };
  // A config the project already has was validated by the caller. It is the
  // user's file: nothing is written to it, so it produces no plan line.
  const hasConfig = existsSync(resolve(root, ...CONFIG_PATH.split('/')));
  const aggregated = aggregate([...artifacts, ...(hasConfig ? [] : [configArtifact])], root);
  const record = lock.hosts[options.host]?.files ?? {};
  const backupDir = options.backup ? (options.backupDir ?? `${BACKUPS_DIR}/${options.stamp ?? stamp()}`) : null;
  const backupFor = (path: string): string | null => backupPathFor(backupDir, path);
  const entries: PlanEntry[] = [];

  for (const artifact of aggregated) {
    const abs = absolute(root, artifact.path);
    const existing = readText(abs);
    const fileRecord = record[artifact.path];

    if (artifact.format === 'text') {
      const content = artifact.content ?? '';
      if (existing === null) {
        entries.push({
          path: artifact.path,
          names: artifact.names,
          format: 'text',
          action: 'create',
          reason: '',
          content,
        });
        continue;
      }
      if (existing === content) {
        entries.push({ path: artifact.path, names: artifact.names, format: 'text', action: 'unchanged', reason: '' });
        continue;
      }
      if (fileRecord?.kind === 'text' && fileRecord.created && fileRecord.digest === digest(existing)) {
        const backup = backupFor(artifact.path);
        entries.push({
          path: artifact.path,
          names: artifact.names,
          format: 'text',
          action: 'update',
          reason: '',
          content,
          ...(backup === null ? {} : { backup }),
        });
        continue;
      }
      entries.push({
        path: artifact.path,
        names: artifact.names,
        format: 'text',
        action: 'conflict',
        reason: 'the file exists and Arniko did not write it; it is not overwritten',
        content,
      });
      continue;
    }

    entries.push(
      mergedEntry({
        path: artifact.path,
        format: artifact.format,
        names: artifact.names,
        patch: artifact.patch ?? {},
        existing,
        record: fileRecord,
        force: options.force,
        backup: backupFor(artifact.path),
        executable: artifact.executable === true,
      }),
    );
  }

  // A file this host owned and this run no longer asks for (a hook that was
  // turned off) is removed rather than left behind. The config is excluded: it
  // is the user's file once it exists, and its absence from the artifact list is
  // deliberate.
  const wanted = new Set(aggregated.map((artifact) => artifact.path));
  for (const [path, fileRecord] of Object.entries(record).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (wanted.has(path) || path === CONFIG_PATH) continue;
    const existing = readText(absolute(root, path));
    if (existing === null) continue;

    if (fileRecord.kind === 'text') {
      if (fileRecord.digest === digest(existing)) {
        entries.push({
          path,
          names: [path],
          format: 'text',
          action: 'delete',
          reason: 'no longer part of this installation',
        });
      } else {
        entries.push({
          path,
          names: [path],
          format: 'text',
          action: 'conflict',
          reason: 'this file changed after Arniko wrote it; it is left in place',
        });
      }
      continue;
    }

    const format: 'json' | 'toml' = path.endsWith('.toml') ? 'toml' : 'json';
    let document: Record<string, unknown>;
    try {
      document = parseDocument(existing, format);
    } catch (error) {
      entries.push({
        path,
        names: [path],
        format,
        action: 'conflict',
        reason: `the existing file could not be read: ${error instanceof Error ? error.message : String(error)}`,
      });
      continue;
    }
    const { working, changed, kept } = stripOwned(document, fileRecord.owned ?? {}, options.force);
    if (fileRecord.created && Object.keys(working).length === 0) {
      entries.push({
        path,
        names: [path],
        format,
        action: 'delete',
        reason: kept.length > 0 ? `kept ${kept.join(', ')}` : 'no longer part of this installation',
      });
    } else if (changed) {
      entries.push({
        path,
        names: [path],
        format,
        action: 'update',
        reason: kept.length > 0 ? `kept the user's value at ${kept.join(', ')}` : '',
        document: working,
        content: serialize(working, format),
      });
    }
  }

  const byPath = new Set(entries.map((entry) => entry.path));
  return {
    host: options.host,
    root,
    action: 'install',
    entries,
    warnings,
    backupDir,
    hooks: {
      prePush: byPath.has(projectPath(root, PRE_PUSH_RUNNER)) ? projectPath(root, PRE_PUSH_RUNNER) : null,
      agent: byPath.has(projectPath(root, AGENT_RUNNER)) ? projectPath(root, AGENT_RUNNER) : null,
    },
  };
}

/**
 * The git hooks directory for a repository, as an absolute path.
 *
 * `git rev-parse --git-path hooks` honours `core.hooksPath`, which is the only
 * way to know where a hook will actually be read from. No repository means no
 * pre-push hook, and the plan says so rather than writing to `.git/hooks` that
 * does not exist.
 */
export function findGitHooks(root: string): string | null {
  if (!existsSync(join(root, '.git'))) return null;
  try {
    const value = execFileSync('git', ['-C', root, 'rev-parse', '--git-path', 'hooks'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return isAbsolute(value) ? value : resolve(root, value);
  } catch {
    return join(root, '.git', 'hooks');
  }
}

/**
 * The uninstall plan: remove what the lock says this host owns, and nothing
 * else. A file another host still references is left in place.
 */
export function planUninstall(input: {
  root: string;
  host: AgentHost;
  lock: InstallLock;
  options: InstallOptions;
}): InstallPlan {
  const { root, host, lock, options } = input;
  const hostRecord = lock.hosts[host];
  if (hostRecord === undefined) {
    return {
      host,
      root,
      action: 'uninstall',
      entries: [],
      warnings: [`nothing is installed for ${host}`],
      backupDir: null,
      hooks: { prePush: null, agent: null },
    };
  }

  const referencedByAnotherHost = new Set<string>();
  for (const [other, record] of Object.entries(lock.hosts)) {
    if (other === host) continue;
    for (const path of Object.keys(record.files)) referencedByAnotherHost.add(path);
  }

  const entries: PlanEntry[] = [];
  const warnings: string[] = [];
  for (const [path, record] of Object.entries(hostRecord.files).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const abs = absolute(root, path);
    const existing = readText(abs);
    if (existing === null) {
      entries.push({ path, names: [path], format: record.kind === 'merge' ? 'json' : 'text', action: 'unchanged', reason: 'already absent' });
      continue;
    }

    if (record.kind === 'text') {
      if (record.digest !== digest(existing)) {
        entries.push({
          path,
          names: [path],
          format: 'text',
          action: 'conflict',
          reason: 'the file changed after Arniko wrote it; it is left in place',
        });
        continue;
      }
      if (referencedByAnotherHost.has(path)) {
        entries.push({ path, names: [path], format: 'text', action: 'unchanged', reason: 'another agent host still uses this file' });
        continue;
      }
      entries.push({ path, names: [path], format: 'text', action: 'delete', reason: '' });
      continue;
    }

    const format: 'json' | 'toml' = path.endsWith('.toml') ? 'toml' : 'json';
    let document: Record<string, unknown>;
    try {
      document = parseDocument(existing, format);
    } catch (error) {
      entries.push({
        path,
        names: [path],
        format,
        action: 'conflict',
        reason: `the file could not be read: ${error instanceof Error ? error.message : String(error)}`,
      });
      continue;
    }

    const { working, changed, kept } = stripOwned(document, record.owned ?? {}, options.force);

    const emptied = Object.keys(working).length === 0;
    if (record.created && emptied && !referencedByAnotherHost.has(path)) {
      entries.push({ path, names: [path], format, action: 'delete', reason: kept.length > 0 ? `kept ${kept.join(', ')}` : '' });
      continue;
    }
    if (!changed) {
      entries.push({
        path,
        names: [path],
        format,
        action: kept.length > 0 ? 'conflict' : 'unchanged',
        reason: kept.length > 0 ? `kept the user's value at ${kept.join(', ')}` : '',
      });
      continue;
    }
    entries.push({
      path,
      names: [path],
      format,
      action: 'update',
      reason: kept.length > 0 ? `kept the user's value at ${kept.join(', ')}` : '',
      document: working,
      content: serialize(working, format),
    });
    if (kept.length > 0) warnings.push(`${path}: ${kept.join(', ')} was edited by the user and is left in place`);
  }

  return {
    host,
    root,
    action: 'uninstall',
    entries,
    warnings,
    backupDir: options.backup ? (options.backupDir ?? `${BACKUPS_DIR}/${options.stamp ?? stamp()}`) : null,
    hooks: { prePush: null, agent: null },
  };
}

/** A plan is non-fatal by definition, but a conflict means apply would skip work. */
export function planExitCode(entries: PlanEntry[]): number {
  const conflicts = entries.filter((entry) => entry.action === 'conflict');
  return conflicts.length === 0 ? 0 : 1;
}

/** The action label a table prints. */
export function actionLabel(action: PlanAction): string {
  return action;
}

/** Confirm a parsed lock has the shape this build reads, or treat it as absent. */
export function readLock(text: string | null): InstallLock {
  if (text === null) return { version: INSTALL_VERSION, hosts: {} };
  try {
    const value = JSON.parse(text) as Partial<InstallLock>;
    if (value.version !== INSTALL_VERSION || typeof value.hosts !== 'object' || value.hosts === null) {
      return { version: INSTALL_VERSION, hosts: {} };
    }
    return value as InstallLock;
  } catch {
    return { version: INSTALL_VERSION, hosts: {} };
  }
}

export { LOCK_PATH };
