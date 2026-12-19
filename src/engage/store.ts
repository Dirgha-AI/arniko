/**
 * The engagement on disk: one JSON file per engagement, replaced atomically.
 *
 * An engagement is exactly the state a resume reads, so it must never be
 * readable in a shape that never existed. The write goes to `<file>.partial`,
 * is written and flushed, and is renamed over the target; a rename is atomic, so
 * a process killed mid-write leaves the previous engagement intact and a
 * `.partial` nobody reads. Writing the target in place instead would leave a
 * truncated JSON document that parses as nothing - and an engagement that lost
 * its steps is the one thing a resume must never be handed.
 *
 * Readers refuse a file they cannot read back as an engagement rather than
 * returning a blank one. Absent and damaged are different answers, and only the
 * first means "no such engagement". The directory is the caller's: this module
 * knows nothing about where an engagement lives in a deployment.
 */

import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  writeSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import type { Engagement, EngagementState } from './types.js';

/** The suffix a stored engagement carries; also the only suffix `engagementIds` lists. */
const SUFFIX = '.json';

/** What an interrupted write leaves behind. Never read, and ignored when listing. */
const PARTIAL = '.partial';

/**
 * Ids name files, so they are restricted to what cannot walk out of the
 * directory and cannot collide with a `.partial` sibling. A caller that passes
 * `../x` gets a refusal naming the id, not a file written outside the directory.
 */
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const STATES: readonly EngagementState[] = [
  'created',
  'authorised',
  'running',
  'stopped',
  'partial',
  'complete',
  'failed',
];

export type EngagementFileReason = 'invalid-id' | 'corrupt' | 'id-mismatch';

/** A stored engagement that cannot be trusted to be the engagement it names. */
export class EngagementFileError extends Error {
  readonly reason: EngagementFileReason;
  readonly path: string;

  constructor(reason: EngagementFileReason, path: string, detail: string) {
    super(`${reason}: ${path}: ${detail}`);
    this.name = 'EngagementFileError';
    this.reason = reason;
    this.path = path;
  }
}

/**
 * The file an engagement lives in, under the caller's directory.
 *
 * Absolute paths resolve against the directory, but an id that needs a path
 * separator to describe it is refused: an engagement id is a name, not a path.
 */
export function engagementPath(dir: string, id: string): string {
  if (!ID.test(id)) {
    throw new EngagementFileError('invalid-id', resolve(dir), `${JSON.stringify(id)} is not an engagement id`);
  }
  return join(resolve(dir), `${id}${SUFFIX}`);
}

/**
 * Best-effort directory flush after the rename.
 *
 * On POSIX the rename itself is durable only once the parent directory is
 * flushed, and a power cut is the event this guards. On Windows a directory
 * cannot be opened for flushing; the call fails there and is skipped, because a
 * process kill - the event the store must survive by contract - is already
 * covered by the atomic rename.
 */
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
 * Writes one engagement, replacing any previous copy atomically.
 *
 * Returns the path written so a caller can log it. A failure before the rename
 * leaves the previous file untouched; the `.partial` it leaves behind is
 * truncated, which is why nothing reads one.
 */
export function writeEngagement(dir: string, engagement: Engagement): string {
  const target = engagementPath(dir, engagement.id);
  const directory = resolve(dir);
  mkdirSync(directory, { recursive: true });
  const partial = `${target}${PARTIAL}`;
  const body = `${JSON.stringify(engagement, null, 2)}\n`;

  const fd = openSync(partial, 'w');
  try {
    writeSync(fd, body, null, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(partial, target);
  flushDirectory(directory);
  return target;
}

/**
 * Reads one engagement, or null when the directory holds no file for it.
 *
 * A file that is there but is not an engagement is an error, not null: a
 * truncated or hand-edited file must stop a resume rather than start it from
 * nothing. Validation is structural and cheap - the version, the id it claims,
 * the state vocabulary, and the arrays the lifecycle writes - which is the
 * difference between a JSON object and this product's engagement.
 */
export function readEngagement(dir: string, id: string): Engagement | null {
  const path = engagementPath(dir, id);
  if (!existsSync(path)) return null;

  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new EngagementFileError('corrupt', path, `unreadable (${(error as NodeJS.ErrnoException).code ?? 'unknown'})`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new EngagementFileError('corrupt', path, `not JSON, ${text.length} bytes: ${JSON.stringify(text.slice(0, 60))}`);
  }
  return assertEngagement(parsed, path, id);
}

/** The ids stored in a directory, in directory order. Partial writes are not ids. */
export function engagementIds(dir: string): string[] {
  const directory = resolve(dir);
  if (!existsSync(directory)) return [];
  return readdirSync(directory)
    .filter((name) => name.endsWith(SUFFIX) && !name.endsWith(`${PARTIAL}${SUFFIX}`))
    .map((name) => name.slice(0, -SUFFIX.length))
    .filter((id) => ID.test(id));
}

/**
 * Every engagement in a directory, read the same way as `readEngagement`.
 *
 * A damaged file stops this as well, naming its path. Silently skipping it would
 * make a listing that drops an engagement look like a listing that has them all.
 */
export function readEngagements(dir: string): Engagement[] {
  const engagements: Engagement[] = [];
  for (const id of engagementIds(dir)) {
    const engagement = readEngagement(dir, id);
    if (engagement) engagements.push(engagement);
  }
  return engagements;
}

function assertEngagement(value: unknown, path: string, id: string): Engagement {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new EngagementFileError('corrupt', path, 'not an object');
  }
  const candidate = value as Partial<Engagement>;
  if (candidate.version !== 1) {
    throw new EngagementFileError('corrupt', path, `version ${String(candidate.version)}, expected 1`);
  }
  if (candidate.id !== id) {
    throw new EngagementFileError('id-mismatch', path, `holds ${JSON.stringify(candidate.id)}`);
  }
  if (typeof candidate.state !== 'string' || !STATES.includes(candidate.state as EngagementState)) {
    throw new EngagementFileError('corrupt', path, `state ${JSON.stringify(candidate.state)}`);
  }
  if (!Array.isArray(candidate.steps)) {
    throw new EngagementFileError('corrupt', path, 'steps is not an array');
  }
  if (!Array.isArray(candidate.unfinished)) {
    throw new EngagementFileError('corrupt', path, 'unfinished is not an array');
  }
  if (typeof candidate.mandateId !== 'string' || typeof candidate.mandateDigest !== 'string') {
    throw new EngagementFileError('corrupt', path, 'no mandate id or digest');
  }
  if (typeof candidate.budget !== 'object' || candidate.budget === null) {
    throw new EngagementFileError('corrupt', path, 'no budget');
  }
  if (typeof candidate.usage !== 'object' || candidate.usage === null) {
    throw new EngagementFileError('corrupt', path, 'no usage');
  }
  return candidate as Engagement;
}
