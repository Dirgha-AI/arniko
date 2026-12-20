/**
 * Performing a plan, and the backup that makes it reversible.
 *
 * Apply is deliberately boring: it writes the content the plan computed, copies
 * the file it is about to change, and records what it now owns. All the
 * judgement happened in `plan.ts`; a bug here is a file written to the wrong
 * path, not a user value replaced.
 */

import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { canonicalJson, digest } from '../contract/canonical.js';
import {
  BACKUPS_DIR,
  CONFIG_PATH,
  LOCK_PATH,
  type InstallLock,
  type InstallOptions,
  type InstallPlan,
  type InstallReport,
  type LockFileRecord,
  type PlanEntry,
} from './types.js';
import { stamp } from './plan.js';

function absolute(root: string, path: string): string {
  return resolve(root, ...path.split('/'));
}

function ensureParent(path: string): void {
  mkdirSync(dirname(path), { recursive: true });
}

function write(path: string, content: string, executable: boolean): void {
  ensureParent(path);
  writeFileSync(path, content);
  if (executable && process.platform !== 'win32') chmodSync(path, 0o755);
}

/** A backup a user can find and restore by hand. */
function backup(root: string, entry: PlanEntry, options: InstallOptions): { path: string; backup: string } | null {
  if (!options.backup) return null;
  const source = absolute(root, entry.path);
  if (!existsSync(source)) return null;
  const target = absolute(root, entry.backup ?? `${BACKUPS_DIR}/${options.stamp ?? stamp()}/${entry.path}`);
  ensureParent(target);
  copyFileSync(source, target);
  return { path: entry.path, backup: target };
}

/** Carry the previous record's `created` flag and backup forward. */
function nextRecord(entry: PlanEntry, previous: LockFileRecord | undefined): LockFileRecord {
  if (entry.format === 'text') {
    return {
      kind: 'text',
      created: entry.action === 'create' ? true : previous?.kind === 'text' ? previous.created : false,
      digest: digest(entry.content ?? ''),
      ...(previous?.backup ? { backup: previous.backup } : {}),
    };
  }
  return {
    kind: 'merge',
    created: entry.action === 'create' ? true : previous?.kind === 'merge' ? previous.created : false,
    owned: entry.owned ?? {},
    ...(previous?.backup ? { backup: previous.backup } : {}),
  };
}

/**
 * Write one plan and return what happened.
 *
 * The lock is written only when its canonical form changed, so an idempotent
 * re-run does not touch a file just to say nothing happened.
 */
export function applyInstall(input: {
  root: string;
  plan: InstallPlan;
  lock: InstallLock;
  options: InstallOptions;
}): InstallReport {
  const { root, plan, options } = input;
  const lock: InstallLock = structuredClone(input.lock);
  const hostRecord = (lock.hosts[options.host] ??= { files: {} });
  const created: string[] = [];
  const updated: string[] = [];
  const unchanged: string[] = [];
  const skipped: string[] = [];
  const deleted: string[] = [];
  const backups: Array<{ path: string; backup: string }> = [];

  for (const entry of plan.entries) {
    const abs = absolute(root, entry.path);
    if (entry.action === 'unchanged') {
      unchanged.push(entry.path);
      continue;
    }
    if (entry.action === 'conflict') {
      skipped.push(entry.path);
      continue;
    }
    if (entry.action === 'delete') {
      rmSync(abs, { force: true });
      delete hostRecord.files[entry.path];
      deleted.push(entry.path);
      continue;
    }
    if (entry.action === 'remove') {
      unchanged.push(entry.path);
      continue;
    }

    const taken = backup(root, entry, options);
    if (taken) backups.push(taken);
    write(abs, entry.content ?? '', entry.executable === true);
    const previous = hostRecord.files[entry.path];
    hostRecord.files[entry.path] = {
      ...nextRecord(entry, previous),
      ...(taken ? { backup: taken.backup.replaceAll('\\', '/') } : previous?.backup ? { backup: previous.backup } : {}),
    };
    if (entry.action === 'create') created.push(entry.path);
    else updated.push(entry.path);
  }

  if (plan.action === 'uninstall' && Object.keys(hostRecord.files).length === 0) {
    delete lock.hosts[options.host];
  }

  const lockText = `${JSON.stringify(lock, null, 2)}\n`;
  const lockPath = absolute(root, LOCK_PATH);
  const finished = (): InstallReport => ({
    plan,
    created,
    updated,
    unchanged,
    skipped,
    deleted,
    backups,
    exitCode: plan.entries.some((entry) => entry.action === 'conflict') ? 1 : 0,
  });
  if (Object.keys(lock.hosts).length === 0) {
    // The last host left, so the lock has nothing to say. Keeping an empty
    // document would make the next install read a file it cannot learn from.
    rmSync(lockPath, { force: true });
    return finished();
  }
  const current = existsSync(lockPath) ? readFileSync(lockPath, 'utf8') : null;
  let same = false;
  if (current !== null) {
    try {
      same = canonicalJson(JSON.parse(current)) === canonicalJson(lock);
    } catch {
      same = false;
    }
  }
  if (!same) {
    ensureParent(lockPath);
    writeFileSync(lockPath, lockText);
  }

  return finished();
}

/** Remove the config only when nothing else references it. */
export function removeConfigIfUnused(root: string, lock: InstallLock): void {
  for (const record of Object.values(lock.hosts)) {
    if (CONFIG_PATH in record.files) return;
  }
  rmSync(absolute(root, CONFIG_PATH), { force: true });
}

/** Delete one file, used by the CLI for a target that is not a plan entry. */
export function removeFile(root: string, path: string): void {
  try {
    unlinkSync(absolute(root, path));
  } catch {
    // Absent is the state the caller wanted.
  }
}
