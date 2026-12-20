/**
 * Scanning added lines across a repository's commits.
 *
 * The blob history pass answers "which committed content ever held a secret".
 * This pass answers the narrower diff question a pull-request gate asks: which
 * commits added a line that holds a secret, and where in that commit's version
 * of the file did the line sit. It reads `git log -p -U0 --all` from a local
 * repository, parses only added lines, and runs the same detector over each
 * contiguous added block so a pair split across adjacent added lines still
 * pairs.
 *
 * The git runner is injectable so the parser and limits can be tested without
 * a repository and a failing runner is testable without a broken disk. Nothing
 * here reaches a network: only `git log` on a local path is invoked.
 */

import { detectText, isSkippedPath, type PairedMatch } from './detect.js';
import { git, type GitOptions } from './git.js';
import { scrubCommitText } from './history.js';
import type { CompiledPack } from './pack.js';
import type { CommitRef, HistoryOrigin } from './types.js';

const DEFAULT_MAX_COMMITS = 500;
const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 120_000;

export type GitRunner = (args: string[], options: GitOptions) => Buffer | string;

export interface AddedLinesOptions {
  /** Commits to read before the scan stops and says it stopped. */
  maxCommits?: number;
  /** Output bytes git may produce. */
  maxBytes?: number;
  timeoutMs?: number;
  /** Extra path segments to leave alone, beside the built-in list. */
  exclude?: string[];
  /** Unwrap encoded values before matching. On unless the caller turns it off. */
  decode?: boolean;
  /** Injected for tests; defaults to the local git runner. */
  gitRunner?: GitRunner;
}

export interface AddedLinesMatch extends PairedMatch {
  origin: HistoryOrigin;
}

export interface AddedLinesScan {
  matches: AddedLinesMatch[];
  /** Commits the log walk read. */
  commits: number;
  /** Added lines the detector examined. */
  addedLines: number;
  skipped: Array<{ file: string; reason: string }>;
  truncated: boolean;
  shallow: boolean;
  bare: boolean;
}

interface DiffCommit {
  ref: CommitRef;
  chunks: Array<{ file: string; startLine: number; lines: string[] }>;
}

function defaultRunner(args: string[], options: GitOptions): Buffer {
  return git(args, options);
}

/** Parses one line's hunk header, returning the first new-file line number. */
function hunkNewStart(line: string): number | null {
  const match = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
  if (!match) return null;
  const value = Number.parseInt(match[1] ?? '', 10);
  return Number.isFinite(value) ? value : null;
}

/** Strips the `b/` prefix git prints on the new side of a diff header. */
function newPath(header: string): string | null {
  const raw = header.slice(4).trim();
  if (raw === '/dev/null') return null;
  let path = raw;
  if (path.startsWith('"') && path.endsWith('"')) {
    try {
      path = JSON.parse(path) as string;
    } catch {
      path = path.slice(1, -1);
    }
  }
  if (path.startsWith('b/')) path = path.slice(2);
  return path === '' ? null : path;
}

/**
 * Parses `git log -p -U0` output into commits and added blocks.
 *
 * The state machine distinguishes a `+++ b/path` header from an added line
 * whose content itself starts with `++`, which a naive prefix check cannot.
 */
export function parseAddedLinesLog(output: string): DiffCommit[] {
  const commits: DiffCommit[] = [];
  const chunks = output.split('\u001e');
  for (const chunk of chunks) {
    if (chunk.trim() === '') continue;
    const newline = chunk.indexOf('\n');
    const header = newline < 0 ? chunk : chunk.slice(0, newline);
    const body = newline < 0 ? '' : chunk.slice(newline + 1);
    const [sha, epoch, date, author, subject] = header.split('\u001f');
    if (sha === undefined || sha === '') continue;
    const ref: CommitRef = {
      sha,
      author: author ?? '',
      date: date ?? '',
      epoch: Number(epoch ?? 0),
      subject: (subject ?? '').slice(0, 200),
    };
    const diffLines = body.split('\n');
    let file: string | null = null;
    let inHunk = false;
    let nextLine = 0;
    let blockStart = 0;
    let block: string[] = [];

    const flush = (): void => {
      if (file !== null && block.length > 0) {
        chunksFor(commits, ref, file, blockStart, block);
      }
      block = [];
    };

    for (const line of diffLines) {
      if (line.startsWith('diff --git ')) {
        flush();
        file = null;
        inHunk = false;
        continue;
      }
      if (!inHunk && line.startsWith('+++ ')) {
        flush();
        file = newPath(line);
        nextLine = 0;
        continue;
      }
      if (!inHunk && line.startsWith('--- ')) {
        continue;
      }
      if (line.startsWith('@@ ')) {
        flush();
        const start = hunkNewStart(line);
        if (start === null) continue;
        inHunk = true;
        nextLine = start;
        continue;
      }
      if (!inHunk) continue;
      if (line.startsWith('+')) {
        if (block.length === 0) blockStart = nextLine;
        block.push(line.slice(1));
        nextLine += 1;
        continue;
      }
      if (line.startsWith('-')) continue;
      if (line.startsWith('\\')) continue;
      flush();
      if (line.startsWith(' ')) nextLine += 1;
    }
    flush();
    // Attach this commit's chunks to its entry even when there are no chunks,
    // so the commit count reflects what was read.
    let entry = commits.find((item) => item.ref.sha === ref.sha);
    if (entry === undefined) {
      entry = { ref, chunks: [] };
      commits.push(entry);
    }
  }
  return commits;
}

/** Adds one added-line block to the commit currently being parsed. */
function chunksFor(
  commits: DiffCommit[],
  ref: CommitRef,
  file: string,
  startLine: number,
  lines: string[]
): void {
  let entry = commits.find((item) => item.ref.sha === ref.sha);
  if (entry === undefined) {
    entry = { ref, chunks: [] };
    commits.push(entry);
  }
  entry.chunks.push({ file, startLine, lines: [...lines] });
}

function describeRepository(repository: string, timeoutMs?: number, runner: GitRunner = defaultRunner): { shallow: boolean; bare: boolean } {
  const options: GitOptions = { cwd: repository, ...(timeoutMs !== undefined ? { timeoutMs } : {}) };
  runner(['rev-parse', '--git-dir'], options);
  const shallow = runner(['rev-parse', '--is-shallow-repository'], options).toString().trim() === 'true';
  const bare = runner(['rev-parse', '--is-bare-repository'], options).toString().trim() === 'true';
  return { shallow, bare };
}

/**
 * Scans added lines across every ref reachable commit.
 *
 * Throws when git cannot read the repository; a caller turns that into a failed
 * scan rather than an empty finding list. Limits that stop the walk are reported
 * in the result, because partial coverage is useful evidence and silence about
 * the part not read is the defect.
 */
export function scanAddedLines(repository: string, pack: CompiledPack, options: AddedLinesOptions = {}): AddedLinesScan {
  const runner = options.gitRunner ?? defaultRunner;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxCommits = options.maxCommits ?? DEFAULT_MAX_COMMITS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const skipped: Array<{ file: string; reason: string }> = [];

  const state = describeRepository(repository, timeoutMs, runner);
  if (state.shallow) {
    skipped.push({
      file: '(history)',
      reason: 'the clone is shallow, so commits before its boundary were not read',
    });
  }

  const args = [
    'log',
    '--all',
    '--reverse',
    '--no-color',
    '--no-ext-diff',
    '--no-textconv',
    '--no-renames',
    '--format=%x1e%H%x1f%ct%x1f%aI%x1f%an%x1f%s',
    '-p',
    '-U0',
  ];
  const raw = runner(args, { cwd: repository, timeoutMs, maxBuffer: maxBytes }).toString('utf8');
  const parsed = parseAddedLinesLog(raw);
  const truncated = parsed.length > maxCommits;
  const commits = truncated ? parsed.slice(0, maxCommits) : parsed;
  if (truncated) {
    skipped.push({
      file: '(history)',
      reason: `${parsed.length - maxCommits} commits were not read: the scan reads at most ${maxCommits}`,
    });
  }

  const excluded = new Set(options.exclude ?? []);
  const matches: AddedLinesMatch[] = [];
  let addedLines = 0;

  for (const commit of commits) {
    const subject = scrubCommitText(commit.ref.subject, pack);
    const ref: CommitRef = { ...commit.ref, subject };
    for (const chunk of commit.chunks) {
      if (isSkippedPath(chunk.file, excluded)) continue;
      const text = chunk.lines.join('\n');
      addedLines += chunk.lines.length;
      const detected = detectText(text, chunk.file, pack, {
        ...(options.decode !== undefined ? { decode: options.decode } : {}),
      });
      if (detected.length === 0) continue;
      const origin: HistoryOrigin = {
        commits: [ref],
        total: 1,
        known: true,
        introduced: ref,
        blob: '',
        paths: [chunk.file],
      };
      for (const entry of detected) {
        if (entry.suppressed !== null) continue;
        const offset = chunk.startLine - 1;
        const relocated: PairedMatch = {
          ...entry,
          match: { ...entry.match, line: entry.match.line + offset },
          ...(entry.component !== null
            ? { component: { ...entry.component, line: entry.component.line + offset } }
            : {}),
          origin,
        };
        matches.push(relocated as AddedLinesMatch);
      }
    }
  }

  return {
    matches,
    commits: commits.length,
    addedLines,
    skipped,
    truncated,
    shallow: state.shallow,
    bare: state.bare,
  };
}
