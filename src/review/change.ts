/**
 * What changed, and which lines of it are new.
 *
 * The comparison is by content, not by a line count: a path whose blob id is
 * equal on both sides holds the same bytes, and calling it touched would send a
 * reviewer to read a file nobody edited. The added-line numbers come from git's
 * own unified diff with zero context, so the brief quotes the same lines a
 * person sees in the pull request.
 *
 * A directory side has no diff to ask git about. That case returns no added
 * lines and the brief says the whole file is in scope; inventing a hunk from a
 * content hash would be a line claim with no diff behind it.
 */

import { execFileSync } from 'node:child_process';
import type { Snapshot } from './snapshot.js';

export interface SnapshotDelta {
  added: string[];
  removed: string[];
  modified: string[];
}

export interface LineDelta {
  addedLines: number[];
  removedLines: number;
}

function assertRef(ref: string): void {
  if (ref.trim() === '') throw new Error('a ref is empty');
  if (ref.startsWith('-')) throw new Error(`"${ref}" starts with a dash, which git would read as an option`);
  if (/[\s\u0000-\u001f]/.test(ref)) throw new Error(`"${ref}" contains whitespace or a control character`);
}

/** Every path one snapshot holds and the other does not, and every path both hold with different bytes. */
export function diffSnapshots(base: Snapshot, head: Snapshot): SnapshotDelta {
  const added: string[] = [];
  const removed: string[] = [];
  const modified: string[] = [];

  for (const [path, object] of base.entries) {
    const atHead = head.entries.get(path);
    if (atHead === undefined) removed.push(path);
    else if (atHead !== object) modified.push(path);
  }
  for (const path of head.entries.keys()) {
    if (!base.entries.has(path)) added.push(path);
  }

  return { added: added.sort(), removed: removed.sort(), modified: modified.sort() };
}

/**
 * The added line numbers and the removed count for one path.
 *
 * `--unified=0` means every hunk header is exact: `@@ -a,b +c,d @@` adds lines
 * `c` through `c + d - 1`. A deleted file has no added lines; a new file's whole
 * body is added.
 */
export function lineDelta(repo: string, base: string, head: string, path: string): LineDelta | null {
  try {
    assertRef(base);
    assertRef(head);
    const output = execFileSync(
      'git',
      ['-C', repo, 'diff', '--unified=0', '--no-color', '--no-ext-diff', base, head, '--', path],
      { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    return parseUnifiedZero(output);
  } catch {
    // A diff git could not produce is not a file with no changes. The caller
    // records the unit with no line numbers and the brief says so.
    return null;
  }
}

export function parseUnifiedZero(patch: string): LineDelta {
  const addedLines: number[] = [];
  let removedLines = 0;
  for (const line of patch.split('\n')) {
    const header = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
    if (!header) continue;
    removedLines += Number(header[1] ?? '1');
    const start = Number((/^@@ -\d+(?:,\d+)? \+(\d+)/.exec(line) ?? [])[1] ?? '0');
    const count = Number(header[2] ?? '1');
    for (let offset = 0; offset < count; offset += 1) addedLines.push(start + offset);
  }
  return { addedLines, removedLines };
}

/** Every changed path a review can name, sorted. */
export function changedFilePaths(delta: SnapshotDelta): string[] {
  return [...delta.added, ...delta.removed, ...delta.modified].sort();
}
