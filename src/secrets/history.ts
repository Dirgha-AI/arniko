/**
 * Reading a repository's history for credentials.
 *
 * A working-tree scan answers "is a credential in the code as it stands". That
 * is the smaller question. A credential that was committed and then deleted is
 * still in the clone of everyone who fetched before the deletion, so it is a live
 * leak that a tree scan reports as clean.
 *
 * What this reads is every commit any ref reaches. An object that only a
 * rewritten-away commit held is not walked, because `rev-list --all` does not
 * list it; that case is out of scope here and is not claimed either way.
 *
 * **The study.** This follows the shape of gitleaks' history scanner (gitleaks
 * v8, MIT, `sources/git.go`): walk the whole history with `--all`, de-duplicate
 * work by blob rather than by commit so a file edited fifty times is read once,
 * and attach the commit that touched the value to the finding. Two things are
 * done differently on purpose. Gitleaks parses the `git log -p -U0` patch
 * stream, and a diff parser is one more place where a failed read can look like
 * a clean history; here the object listing is git's own machine format and the
 * blob reader is `cat-file --batch`, whose framing is a byte count rather than
 * a heuristic. And every git call that fails becomes an error, because gitleaks
 * itself treats unexpected stderr as fatal and this repository has already paid
 * for the alternative three times.
 *
 * No network is used here. `git.ts` is the only place a URL is touched.
 */

import { detectText, isSkippedPath, redact, type PairedMatch } from './detect.js';
import { git } from './git.js';
import type { CompiledPack } from './pack.js';
import type { CommitRef, HistoryOrigin } from './types.js';

/** Blobs one history scan reads before it stops and says it stopped. */
const DEFAULT_MAX_BLOBS = 20_000;

/** A blob larger than this is not source, and a rule over it is a denial of service. */
const DEFAULT_MAX_BLOB_BYTES = 4 * 1024 * 1024;

/** Blobs one `cat-file --batch` invocation reads. */
const BATCH_SIZE = 128;

/** Commits kept per matched blob. The introduction is the first. */
const MAX_COMMITS_PER_BLOB = 100;

export interface HistoryOptions {
  /** Blobs the scan may read. Past this the result says it was truncated. */
  maxBlobs?: number;
  /** Blobs above this size are skipped and named. */
  maxBlobBytes?: number;
  /** Unwrap encoded values before matching. On unless the caller turns it off. */
  decode?: boolean;
  timeoutMs?: number;
  /** Extra path segments to leave alone, beside the built-in list. */
  exclude?: string[];
}

export interface HistoryMatch extends PairedMatch {
  origin: HistoryOrigin;
}

export interface HistoryScan {
  matches: HistoryMatch[];
  /** Commits reachable from any ref. */
  commits: number;
  /** Blobs whose contents were read. */
  blobs: number;
  /** Work this scan did not do, with the reason. Never silent. */
  skipped: Array<{ file: string; reason: string }>;
  /** True when a limit stopped the walk before history was finished. */
  truncated: boolean;
  /** True when the clone has no history before its shallow boundary. */
  shallow: boolean;
  /** True when the repository has no working tree, so no file pass is possible. */
  bare: boolean;
}

interface BlobEntry {
  oid: string;
  paths: string[];
  size: number;
}

/**
 * The commits whose diff added or removed one blob, oldest first.
 *
 * `--find-object` is git's own answer to "which commits touched this exact
 * content", which is the question a finding has to answer: not which commit last
 * wrote the path, but which one carried these bytes. `total` is how many there
 * are; `commits` holds the first hundred of them, because a hot file can be
 * touched thousands of times and the introduction is what a reader needs.
 *
 * `scrub` runs over each commit subject. A subject is free text written by a
 * person, and people paste credentials into commit messages.
 */
export interface CommitLookupOptions {
  timeoutMs?: number;
  /** Runs over each subject. A commit subject is free text that people paste keys into. */
  scrub?: (text: string) => string;
  /** How many commits to keep. Defaults to 100; the total is counted regardless. */
  max?: number;
}

export function commitsTouching(
  repository: string,
  oid: string,
  options: CommitLookupOptions = {}
): { commits: CommitRef[]; total: number } {
  const max = options.max ?? MAX_COMMITS_PER_BLOB;
  const output = git(
    ['log', '--all', `--find-object=${oid}`, '--reverse', '--format=%H%x1f%ct%x1f%aI%x1f%an%x1f%s'],
    { cwd: repository, ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}) }
  ).toString('utf8');

  const commits: CommitRef[] = [];
  let total = 0;
  for (const line of output.split('\n')) {
    if (line.trim() === '') continue;
    const [sha, epoch, date, author, subject] = line.split('\u001f');
    if (sha === undefined || sha === '') continue;
    total += 1;
    if (commits.length >= max) continue;
    const text = (subject ?? '').slice(0, 200);
    commits.push({
      sha,
      author: author ?? '',
      date: date ?? '',
      epoch: Number(epoch ?? 0),
      subject: options.scrub === undefined ? text : options.scrub(text),
    });
  }
  return { commits, total };
}

/** Whether git considers this a repository at all, and what it is missing. */
function describeRepository(
  repository: string,
  timeoutMs?: number
): { shallow: boolean; commits: number; bare: boolean } {
  const options = { cwd: repository, ...(timeoutMs !== undefined ? { timeoutMs } : {}) };
  try {
    git(['rev-parse', '--git-dir'], options);
  } catch (error) {
    throw new Error(
      `the target is not a git repository, so there is no history to read: ${(error as Error).message}`
    );
  }
  const shallow = git(['rev-parse', '--is-shallow-repository'], options).toString('utf8').trim() === 'true';
  const bare = git(['rev-parse', '--is-bare-repository'], options).toString('utf8').trim() === 'true';
  const commits = Number.parseInt(git(['rev-list', '--all', '--count'], options).toString('utf8').trim(), 10);
  return { shallow, commits: Number.isFinite(commits) ? commits : 0, bare };
}

/**
 * Every blob reachable from any ref, with its paths and size.
 *
 * A blob is listed once however many commits carried it, which is the whole
 * reason this walk is affordable: a file edited a hundred times is read once,
 * and a value that survives those edits is reported once with every commit that
 * touched it.
 */
function listBlobs(
  repository: string,
  options: { maxBlobs: number; maxBlobBytes: number; exclude: string[]; timeoutMs?: number }
): { blobs: BlobEntry[]; skipped: Array<{ file: string; reason: string }>; truncated: boolean } {
  const skipped: Array<{ file: string; reason: string }> = [];
  const excluded = new Set(options.exclude);
  const listing = git(['rev-list', '--objects', '--all'], {
    cwd: repository,
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  })
    .toString('utf8')
    .split('\n');

  const paths = new Map<string, string[]>();
  for (const line of listing) {
    const space = line.indexOf(' ');
    if (space <= 0) continue;
    const oid = line.slice(0, space);
    const path = line.slice(space + 1);
    if (path === '') continue;
    const known = paths.get(oid);
    if (known === undefined) paths.set(oid, [path]);
    else if (!known.includes(path)) known.push(path);
  }

  const oids = [...paths.keys()];
  if (oids.length === 0) return { blobs: [], skipped, truncated: false };

  const checked = git(['cat-file', '--batch-check=%(objecttype) %(objectname) %(objectsize)'], {
    cwd: repository,
    input: `${oids.join('\n')}\n`,
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  }).toString('utf8');

  const blobs: BlobEntry[] = [];
  let overLimit = 0;
  for (const line of checked.split('\n')) {
    const [type, oid, size] = line.split(' ');
    // A path-bearing object git cannot describe is history this scan did not
    // read. Skipping it in silence would make the count of blobs read a claim
    // about content nobody looked at.
    if (type === 'missing' || type === 'ambiguous') {
      skipped.push({ file: paths.get(oid ?? '')?.[0] ?? String(oid), reason: 'git could not read this object' });
      continue;
    }
    if (type !== 'blob' || oid === undefined) continue;
    const bytes = Number(size);
    const known = paths.get(oid);
    if (known === undefined) continue;
    if (Number.isFinite(bytes) && bytes > options.maxBlobBytes) {
      skipped.push({ file: known[0] ?? oid, reason: `${bytes} bytes is above the ${options.maxBlobBytes}-byte history limit` });
      continue;
    }
    const sorted = [...known].sort((a, b) => a.localeCompare(b));
    if (sorted.every((path) => isSkippedPath(path, excluded))) continue;
    blobs.push({ oid, paths: sorted, size: Number.isFinite(bytes) ? bytes : 0 });
  }

  blobs.sort((a, b) => (a.paths[0] ?? '').localeCompare(b.paths[0] ?? ''));
  const kept = blobs.slice(0, options.maxBlobs);
  overLimit = blobs.length - kept.length;
  if (overLimit > 0) {
    skipped.push({
      file: '(history)',
      reason: `${overLimit} blobs were not read: the scan reads at most ${options.maxBlobs}`,
    });
  }
  return { blobs: kept, skipped, truncated: overLimit > 0 };
}

/**
 * Reads blobs in batches through `cat-file --batch`.
 *
 * The framing is a header line carrying the byte count, so a blob that contains
 * newlines or NULs cannot end an entry early. Every blob in the batch ends up
 * with either its bytes or a `null` and a place in `failures`: a batch that stops
 * early leaves the rest of it unaccounted for otherwise, and unaccounted for is
 * the same as never asked.
 */
function readBlobs(
  repository: string,
  entries: BlobEntry[],
  timeoutMs?: number
): { contents: Map<string, Buffer | null>; failures: string[] } {
  const contents = new Map<string, Buffer | null>();
  const failures: string[] = [];
  const fail = (entry: BlobEntry): void => {
    contents.set(entry.oid, null);
    failures.push(entry.paths[0] ?? entry.oid);
  };

  for (let start = 0; start < entries.length; start += BATCH_SIZE) {
    const batch = entries.slice(start, start + BATCH_SIZE);
    const output = git(['cat-file', '--batch'], {
      cwd: repository,
      input: `${batch.map((entry) => entry.oid).join('\n')}\n`,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });

    let offset = 0;
    for (const entry of batch) {
      const headerEnd = output.indexOf(0x0a, offset);
      if (headerEnd < 0) {
        fail(entry);
        continue;
      }
      const header = output.subarray(offset, headerEnd).toString('utf8').split(' ');
      offset = headerEnd + 1;
      const size = Number(header[2]);
      if (header.length < 3 || !Number.isFinite(size) || size < 0) {
        fail(entry);
        continue;
      }
      const end = offset + size;
      if (end > output.length) {
        fail(entry);
        continue;
      }
      contents.set(entry.oid, output.subarray(offset, end));
      offset = end + 1;
    }
  }

  return { contents, failures };
}

/**
 * Scans one repository's history.
 *
 * Throws when the repository cannot be read; a caller must not turn that into a
 * clean result. Limits that stop the walk are reported in the result instead,
 * because partial coverage over a history that was read is useful evidence and
 * silence about the part that was not is the defect.
 */
export function scanHistory(repository: string, pack: CompiledPack, options: HistoryOptions = {}): HistoryScan {
  const limits = {
    maxBlobs: options.maxBlobs ?? DEFAULT_MAX_BLOBS,
    maxBlobBytes: options.maxBlobBytes ?? DEFAULT_MAX_BLOB_BYTES,
    exclude: options.exclude ?? [],
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  };

  const repositoryState = describeRepository(repository, options.timeoutMs);
  const listed = listBlobs(repository, limits);
  const skipped = [...listed.skipped];
  if (repositoryState.shallow) {
    skipped.push({
      file: '(history)',
      reason: 'the clone is shallow, so commits before its boundary were not read',
    });
  }

  const { contents, failures } = readBlobs(repository, listed.blobs, options.timeoutMs);
  for (const file of failures) skipped.push({ file, reason: 'git could not return this blob' });

  const matches: HistoryMatch[] = [];
  const origins = new Map<string, HistoryOrigin>();
  let blobsRead = 0;

  for (const entry of listed.blobs) {
    const content = contents.get(entry.oid);
    if (content === undefined || content === null) continue;
    if (content.includes(0)) {
      skipped.push({ file: entry.paths[0] ?? entry.oid, reason: 'binary content' });
      continue;
    }
    blobsRead += 1;
    const text = content.toString('utf8');
    const detected = detectText(text, entry.paths[0] ?? entry.oid, pack, { decode: options.decode });
    if (detected.length === 0) continue;

    let origin = origins.get(entry.oid);
    if (origin === undefined) {
      let commits: CommitRef[] = [];
      let total = 0;
      let known = true;
      try {
        const touched = commitsTouching(repository, entry.oid, {
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          scrub: (text) => scrubCommitText(text, pack),
        });
        commits = touched.commits;
        total = touched.total;
      } catch (error) {
        // The finding stands without its commit. What must not happen is a count
        // of zero, which would read as "no commit carried this".
        known = false;
        skipped.push({
          file: entry.paths[0] ?? entry.oid,
          reason: `git could not name the commits that carried this blob: ${(error as Error).message}`,
        });
      }
      origin = {
        commits,
        total,
        known,
        introduced: commits[0] ?? null,
        blob: entry.oid,
        paths: entry.paths,
      };
      origins.set(entry.oid, origin);
    }
    for (const match of detected) matches.push({ ...match, origin });
  }

  return {
    matches,
    commits: repositoryState.commits,
    blobs: blobsRead,
    skipped,
    truncated: listed.truncated,
    shallow: repositoryState.shallow,
    bare: repositoryState.bare,
  };
}

/**
 * A commit subject with any credential in it redacted.
 *
 * A subject is free text and people paste keys into it. The same pack that reads
 * the file reads the subject, so what is redacted is what this build recognises,
 * and a value it does not recognise stays as written — which is what any
 * redaction can promise.
 */
export function scrubCommitText(text: string, pack: CompiledPack): string {
  let scrubbed = text;
  for (const entry of detectText(text, '', pack, { decode: false })) {
    if (entry.match.secret.length === 0) continue;
    scrubbed = scrubbed.split(entry.match.secret).join(redact(entry.match.secret));
  }
  return scrubbed;
}
