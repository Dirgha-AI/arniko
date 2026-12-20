/**
 * The target mandate store: one JSON file per target, replaced atomically.
 *
 * A target is a named thing the engagement may test, paired with the signed
 * mandate that authorises it. The mandate is parsed with `parseMandate` before
 * anything is written, and when a key resolver is supplied the signature is
 * verified too: an unverified mandate is refused, never stored. Writes follow
 * the same temp-file-plus-rename pattern as the engagement store, so a process
 * killed mid-write leaves the previous record intact and at most a `.partial`
 * sibling that no reader ever opens.
 *
 * Readers refuse a file they cannot read back as a target rather than returning
 * a blank one. Absent and damaged are different answers.
 */

import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import {
  MandateParseError,
  parseMandate,
  verifyMandate,
  type PublicKeyResolver,
} from '../scope/mandate.js';
import type { Mandate } from '../scope/types.js';

/** One stored target: a name and the mandate that authorises testing it. */
export interface TargetRecord {
  readonly id: string;
  readonly name: string;
  readonly mandate: Mandate;
  readonly addedAt: string;
}

export interface AddTargetOptions {
  /** Trusted-key lookup; when supplied, the mandate signature must verify. */
  readonly resolveKey?: PublicKeyResolver;
  /** Timestamp recorded as `addedAt`; defaults to the current time. */
  readonly now?: string;
}

export type AddTargetResult =
  | { readonly ok: true; readonly record: TargetRecord }
  | { readonly ok: false; readonly reason: string };

/** The suffix a stored target carries; also the only suffix `listTargets` lists. */
const SUFFIX = '.json';

/** What an interrupted write leaves behind. Never read, and ignored when listing. */
const PARTIAL = '.partial';

/** Ids name files, so they are restricted to what cannot walk out of the directory. */
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

export type TargetFileReason = 'invalid-id' | 'corrupt' | 'id-mismatch';

/** A stored target that cannot be trusted to be the target it names. */
export class TargetFileError extends Error {
  readonly reason: TargetFileReason;
  readonly path: string;

  constructor(reason: TargetFileReason, path: string, detail: string) {
    super(`${reason}: ${path}: ${detail}`);
    this.name = 'TargetFileError';
    this.reason = reason;
    this.path = path;
  }
}

/** The file a target lives in, under the caller's directory. */
export function targetPath(dir: string, id: string): string {
  if (!ID.test(id)) {
    throw new TargetFileError('invalid-id', resolve(dir), `${JSON.stringify(id)} is not a target id`);
  }
  return join(resolve(dir), `${id}${SUFFIX}`);
}

/** Best-effort directory flush after the rename (unavailable on Windows). */
function flushDirectory(directory: string): void {
  try {
    const fd = openSync(directory, 'r');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Not available on this platform (Windows) or on this filesystem.
  }
}

/**
 * Publishes `partial` as `target` without replacing an existing file.
 *
 * `renameSync` would silently overwrite a target another process stored
 * between a caller's existence check and its write, and a mandate store must
 * never replace the target it refused as a duplicate. A hard link fails with
 * `EEXIST` instead, so exactly one writer wins; the partial is removed either
 * way. Returns false when the target already existed.
 *
 * Needs a filesystem with hard links (Linux, macOS, NTFS); the store is a
 * server-side directory, not a removable FAT volume.
 */
export function publishNoClobber(partial: string, target: string): boolean {
  try {
    linkSync(partial, target);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw error;
  } finally {
    try {
      unlinkSync(partial);
    } catch {
      // Already gone, or cleanup itself failed; the publish result stands.
    }
  }
}

/**
 * Validates and stores one target, atomically.
 *
 * Refusals carry a named reason: `invalid-mandate`, `unverified-mandate`,
 * `invalid-id`, `invalid-name` or `duplicate-target`. Nothing is written when
 * the result is not ok.
 */
export function addTarget(
  dir: string,
  name: string,
  mandate: unknown,
  opts: AddTargetOptions = {},
): AddTargetResult {
  if (typeof name !== 'string' || name.trim().length === 0) {
    return { ok: false, reason: 'invalid-name: target name must be a non-empty string' };
  }

  let parsed: Mandate;
  try {
    parsed = parseMandate(mandate);
  } catch (error) {
    const detail = error instanceof MandateParseError ? error.message : String(error);
    return { ok: false, reason: `invalid-mandate: ${detail}` };
  }

  if (opts.resolveKey !== undefined) {
    const verification = verifyMandate(parsed, { resolveKey: opts.resolveKey });
    if (!verification.valid) {
      return {
        ok: false,
        reason: `unverified-mandate: ${verification.failures.join(', ') || 'mandate-unverified'}`,
      };
    }
  }

  if (!ID.test(parsed.id)) {
    return { ok: false, reason: `invalid-id: ${JSON.stringify(parsed.id)} is not a target id` };
  }

  const target = targetPath(dir, parsed.id);
  if (existsSync(target)) {
    return { ok: false, reason: `duplicate-target: ${JSON.stringify(parsed.id)} already exists` };
  }

  const record: TargetRecord = {
    id: parsed.id,
    name,
    mandate: parsed,
    addedAt: opts.now ?? new Date().toISOString(),
  };

  const directory = resolve(dir);
  mkdirSync(directory, { recursive: true });
  const partial = `${target}${PARTIAL}`;
  const body = `${JSON.stringify(record, null, 2)}\n`;
  try {
    const fd = openSync(partial, 'w');
    try {
      writeSync(fd, body, null, 'utf8');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // The existsSync above is a fast path with a nice message, not the guard:
    // a concurrent add can slip between it and this write, and the publish
    // refuses rather than replacing what the other writer stored.
    if (!publishNoClobber(partial, target)) {
      return { ok: false, reason: `duplicate-target: ${JSON.stringify(parsed.id)} already exists` };
    }
  } catch (error) {
    try {
      unlinkSync(partial);
    } catch {
      // Nothing to clean up, or cleanup itself failed; the original error wins.
    }
    throw error;
  }
  flushDirectory(directory);
  return { ok: true, record };
}

/** Reads one target, or null when the directory holds no file for it. */
export function getTarget(dir: string, id: string): TargetRecord | null {
  const path = targetPath(dir, id);
  if (!existsSync(path)) return null;

  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new TargetFileError(
      'corrupt',
      path,
      `unreadable (${(error as NodeJS.ErrnoException).code ?? 'unknown'})`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TargetFileError('corrupt', path, `not JSON, ${text.length} bytes`);
  }
  return assertTarget(parsed, path, id);
}

/** Every target in a directory, sorted by id. Partial writes are not targets. */
export function listTargets(dir: string): TargetRecord[] {
  const directory = resolve(dir);
  if (!existsSync(directory)) return [];
  const ids = readdirSync(directory)
    .filter((name) => name.endsWith(SUFFIX) && !name.endsWith(`${PARTIAL}${SUFFIX}`))
    .map((name) => name.slice(0, -SUFFIX.length))
    .filter((id) => ID.test(id))
    .sort();
  const targets: TargetRecord[] = [];
  for (const id of ids) {
    const target = getTarget(directory, id);
    if (target) targets.push(target);
  }
  return targets;
}

/** Removes one target. Returns false when there was no such target. */
export function removeTarget(dir: string, id: string): boolean {
  const path = targetPath(dir, id);
  if (!existsSync(path)) return false;
  unlinkSync(path);
  flushDirectory(resolve(dir));
  return true;
}

function assertTarget(value: unknown, path: string, id: string): TargetRecord {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TargetFileError('corrupt', path, 'not an object');
  }
  const candidate = value as Partial<TargetRecord>;
  if (candidate.id !== id) {
    throw new TargetFileError('id-mismatch', path, `holds ${JSON.stringify(candidate.id)}`);
  }
  if (typeof candidate.name !== 'string' || candidate.name.trim().length === 0) {
    throw new TargetFileError('corrupt', path, 'name is missing or empty');
  }
  if (typeof candidate.addedAt !== 'string') {
    throw new TargetFileError('corrupt', path, 'addedAt is missing');
  }
  let mandate: Mandate;
  try {
    mandate = parseMandate(candidate.mandate);
  } catch (error) {
    throw new TargetFileError(
      'corrupt',
      path,
      `mandate is invalid (${error instanceof Error ? error.message : String(error)})`,
    );
  }
  return { id, name: candidate.name, mandate, addedAt: candidate.addedAt };
}
