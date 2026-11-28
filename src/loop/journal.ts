/**
 * The journal: the only thing a loop keeps that a scan does not.
 *
 * A scan document is self-describing and disposable. A loop is a claim about a
 * sequence, so it needs the sequence: which document was produced, on which
 * commit, and what came before it. This file is that record, one JSON object per
 * line, in the order the reports were made.
 *
 * Tamper evidence is by chaining, not by trust. Each entry carries the digest of
 * the previous entry, and its own hash covers every field it holds including that
 * digest. Editing an entry in the middle breaks its hash; removing one breaks the
 * next entry's link; reordering breaks the sequence numbers. `verifyJournal`
 * recomputes all of it, and also re-digests each document still on disk, so a
 * document edited after it was reported is caught as well.
 *
 * What this does not do, and the report says so: it does not prove a document was
 * produced by a scan rather than written by hand. Only the commit link and a
 * re-run can say that, and the report names the commit it checked.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { digest } from '../contract/canonical.js';
import type { ContractDocument } from '../contract/types.js';
import { documentDigest } from './census.js';

export interface JournalDocument {
  /** Absolute, or relative to the journal file's directory. */
  path: string;
  digest: string;
  scanId: string;
  completedAt: string | null;
}

export interface LoopJournalEntry {
  seq: number;
  /** When the report was made, not when the scan ran. */
  at: string;
  repository: string | null;
  commit: string | null;
  document: JournalDocument;
  previous: string | null;
  hash: string;
}

/** The hash of everything an entry holds except its own hash. */
export function entryHash(entry: Omit<LoopJournalEntry, 'hash'>): string {
  return digest(entry);
}

export function readJournal(path: string): LoopJournalEntry[] {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw error;
  }
  return text
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line, index) => {
      try {
        return JSON.parse(line) as LoopJournalEntry;
      } catch {
        throw new Error(`journal entry ${index + 1} is not JSON: ${line.slice(0, 80)}`);
      }
    });
}

export interface JournalVerification {
  ok: boolean;
  entries: number;
  problems: string[];
  /** Entries whose document was re-digested, by path. */
  checked: string[];
  /**
   * Documents the chain names that are no longer on disk, so their digest could
   * not be recomputed. A reader has to see these: the chain is verified against
   * the entries, and an entry whose document is gone proves nothing about that
   * document.
   */
  missing: string[];
  /** False for a journal path that holds no file, which is not the same as an empty one. */
  exists: boolean;
}

/**
 * Recomputes the chain. `documents` maps an entry's stored path to the digest the
 * caller computed from the file it read, for documents the caller already has;
 * any other entry is re-digested from disk when its file is still there.
 */
export function verifyJournal(path: string, documents: Map<string, string> = new Map()): JournalVerification {
  const entries = readJournal(path);
  const problems: string[] = [];
  const checked: string[] = [];
  const missing: string[] = [];
  const exists = existsSync(path);
  let previous: string | null = null;

  for (const [index, entry] of entries.entries()) {
    const expectedSeq = index + 1;
    // A hand-edited journal can hold anything. A malformed line is a problem to
    // report, not an exception to throw at whoever runs `loop verify`.
    if (!entry || typeof entry !== 'object' || typeof entry.document?.path !== 'string') {
      problems.push(`entry ${expectedSeq} is not a journal entry`);
      previous = entry?.hash ?? null;
      continue;
    }
    if (entry.seq !== expectedSeq) problems.push(`entry ${expectedSeq} is numbered ${entry.seq}`);
    if (entry.previous !== previous) problems.push(`entry ${expectedSeq} does not link to entry ${expectedSeq - 1}`);
    const { hash, ...rest } = entry;
    const recomputed = entryHash(rest);
    if (recomputed !== hash) problems.push(`entry ${expectedSeq} does not hash to what it holds`);
    previous = entry.hash;

    const stored = entry.document.path;
    const absolute = isAbsolute(stored) ? stored : resolve(dirname(path), stored);
    const known = documents.get(stored) ?? documents.get(absolute);
    const actual = known ?? digestOnDisk(absolute);
    if (actual === null) {
      missing.push(stored);
      continue;
    }
    if (actual !== entry.document.digest) {
      problems.push(`entry ${expectedSeq} recorded a document digest the document no longer has`);
    } else {
      checked.push(stored);
    }
  }

  return { ok: problems.length === 0, entries: entries.length, problems, checked, missing, exists };
}

/** A document's digest as it stands on disk, or null when it is gone or unreadable. */
function digestOnDisk(file: string): string | null {
  if (!existsSync(file)) return null;
  try {
    return documentDigest(JSON.parse(readFileSync(file, 'utf8')) as ContractDocument);
  } catch {
    // A file that is no longer JSON cannot be the document that was recorded.
    return '';
  }
}

/** The document path as the journal stores it: relative to the journal when it can be. */
export function journalPath(journal: string, document: string): string {
  const absolute = resolve(document);
  const base = dirname(resolve(journal));
  const relativePath = relative(base, absolute);
  return relativePath.startsWith('..') || isAbsolute(relativePath) ? absolute : relativePath;
}

export interface AppendInput {
  repository: string | null;
  commit: string | null;
  document: JournalDocument;
  /** The instant of the report. Defaults to now. */
  at?: string;
}

function endsWithNewline(path: string): boolean {
  try {
    const text = readFileSync(path, 'utf8');
    return text === '' || text.endsWith('\n');
  } catch {
    return true;
  }
}

/**
 * Appends one entry, after verifying the entries already there.
 *
 * A journal that does not verify is not appended to: writing a new link onto a
 * broken chain would launder the break. The error says which entry failed, so the
 * operator can look at it rather than at this module.
 */
export function appendJournal(path: string, input: AppendInput): { entry: LoopJournalEntry; verification: JournalVerification } {
  const before = verifyJournal(path);
  if (!before.ok) {
    throw new Error(`the journal at ${path} does not verify, so nothing was appended:\n- ${before.problems.join('\n- ')}`);
  }
  const entries = readJournal(path);
  const last = entries.at(-1);
  const body: Omit<LoopJournalEntry, 'hash'> = {
    seq: entries.length + 1,
    at: input.at ?? new Date().toISOString(),
    repository: input.repository,
    commit: input.commit,
    document: input.document,
    previous: last?.hash ?? null,
  };
  const entry: LoopJournalEntry = { ...body, hash: entryHash(body) };
  mkdirSync(dirname(resolve(path)), { recursive: true });
  // A journal written by something else may lack the final newline; joining two
  // entries on one line would make both unreadable rather than one.
  const prefix = endsWithNewline(path) ? '' : entries.length > 0 ? '\n' : '';
  writeFileSync(path, `${prefix}${JSON.stringify(entry)}\n`, { flag: 'a' });
  return { entry, verification: verifyJournal(path) };
}
