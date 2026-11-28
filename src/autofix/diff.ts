/**
 * A unified diff, built from two versions of a file.
 *
 * The diff is the artefact a person reviews, so it is a real diff rather than a
 * summary of one: context lines, `-` and `+` runs, and `@@` hunk headers whose
 * counts are computed from the emitted hunks. Reviewers and `git apply` both
 * read this format, and a patch that does not apply is not a patch.
 */

const CONTEXT = 3;
/** Beyond this many differing lines, fall back to one hunk for the whole file. */
const MAX_EDIT_DISTANCE = 4000;

type Op = { kind: 'same' | 'del' | 'add'; line: string };

function splitLines(text: string): { lines: string[]; trailingNewline: boolean } {
  const trailingNewline = text.endsWith('\n');
  const body = trailingNewline ? text.slice(0, -1) : text;
  return { lines: body === '' ? [] : body.split('\n'), trailingNewline };
}

function myers(before: string[], after: string[]): Op[] | null {
  const n = before.length;
  const m = after.length;
  const max = Math.min(n + m, MAX_EDIT_DISTANCE);
  const offset = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace: Int32Array[] = [];

  for (let d = 0; d <= max; d += 1) {
    trace.push(Int32Array.from(v));
    for (let k = -d; k <= d; k += 2) {
      let x: number;
      if (k === -d || (k !== d && (v[k - 1 + offset] ?? 0) < (v[k + 1 + offset] ?? 0))) {
        x = v[k + 1 + offset] ?? 0;
      } else {
        x = (v[k - 1 + offset] ?? 0) + 1;
      }
      let y = x - k;
      while (x < n && y < m && before[x] === after[y]) {
        x += 1;
        y += 1;
      }
      v[k + offset] = x;
      if (x >= n && y >= m) {
        // Walk the trace backwards to recover the edit script.
        const ops: Op[] = [];
        let cx = n;
        let cy = m;
        for (let step = d; step > 0; step -= 1) {
          const snapshot = trace[step];
          const ks = cx - cy;
          const down = ks === -step || (ks !== step && (snapshot?.[ks - 1 + offset] ?? 0) < (snapshot?.[ks + 1 + offset] ?? 0));
          const prevK = down ? ks + 1 : ks - 1;
          const prevX = snapshot?.[prevK + offset] ?? 0;
          const prevY = prevX - prevK;
          while (cx > prevX && cy > prevY) {
            ops.push({ kind: 'same', line: before[cx - 1] ?? '' });
            cx -= 1;
            cy -= 1;
          }
          if (down) {
            ops.push({ kind: 'add', line: after[prevY] ?? '' });
          } else {
            ops.push({ kind: 'del', line: before[prevX] ?? '' });
          }
          cx = prevX;
          cy = prevY;
        }
        while (cx > 0 && cy > 0) {
          ops.push({ kind: 'same', line: before[cx - 1] ?? '' });
          cx -= 1;
          cy -= 1;
        }
        return ops.reverse();
      }
    }
  }
  return null;
}

/** Every line replaced, which is still a valid patch when no edit script is cheap enough. */
function wholeFile(before: string[], after: string[]): Op[] {
  return [
    ...before.map((line): Op => ({ kind: 'del', line })),
    ...after.map((line): Op => ({ kind: 'add', line })),
  ];
}

function hunkRange(start: number, count: number): string {
  const line = count === 0 ? start : start + 1;
  return count === 1 ? `${line}` : `${line},${count}`;
}

export interface DiffOptions {
  /** Path shown after `---` and `+++`. */
  file: string;
  context?: number;
}

/**
 * The unified diff between two texts, or the empty string when they match.
 *
 * The three-way comparison is on lines: a change inside a line shows as a
 * removed line and an added one, which is how a reviewer reads it.
 */
export function unifiedDiff(beforeText: string, afterText: string, options: DiffOptions): string {
  if (beforeText === afterText) return '';
  const before = splitLines(beforeText);
  const after = splitLines(afterText);
  const ops = myers(before.lines, after.lines) ?? wholeFile(before.lines, after.lines);
  const context = options.context ?? CONTEXT;

  const changed = ops.map((op) => op.kind !== 'same');
  const firstChange = changed.indexOf(true);
  if (firstChange === -1) return '';

  const out: string[] = [`--- a/${options.file}`, `+++ b/${options.file}`];


  // Positions are walked over the op list so each hunk's counts come from the
  // lines it actually prints.
  const beforeAt: number[] = [];
  const afterAt: number[] = [];
  let b = 0;
  let a = 0;
  for (const op of ops) {
    beforeAt.push(b);
    afterAt.push(a);
    if (op.kind !== 'add') b += 1;
    if (op.kind !== 'del') a += 1;
  }

  const lastBeforeOp = ops.reduce((last, op, i) => (op.kind === 'add' ? last : i), -1);
  const lastAfterOp = ops.reduce((last, op, i) => (op.kind === 'del' ? last : i), -1);
  const changeIndices = changed.flatMap((isChange, i) => (isChange ? [i] : []));
  let cursor = 0;
  while (cursor < changeIndices.length) {
    // A hunk runs to the last change within `2 * context` of the one before it,
    // so two changes closer than that share a hunk the way git's do.
    let last = cursor;
    while (
      last + 1 < changeIndices.length &&
      (changeIndices[last + 1] ?? 0) - (changeIndices[last] ?? 0) <= context * 2
    ) {
      last += 1;
    }
    const hunkStart = Math.max(0, (changeIndices[cursor] ?? 0) - context);
    const hunkEnd = Math.min(ops.length, (changeIndices[last] ?? 0) + 1 + context);

    const slice = ops.slice(hunkStart, hunkEnd);
    const beforeCount = slice.filter((op) => op.kind !== 'add').length;
    const afterCount = slice.filter((op) => op.kind !== 'del').length;
    const beforeStart = beforeAt[hunkStart] ?? 0;
    const afterStart = afterAt[hunkStart] ?? 0;

    out.push(`@@ -${hunkRange(beforeStart, beforeCount)} +${hunkRange(afterStart, afterCount)} @@`);
    for (let offset = 0; offset < slice.length; offset += 1) {
      const op = slice[offset];
      if (!op) continue;
      const prefix = op.kind === 'same' ? ' ' : op.kind === 'del' ? '-' : '+';
      out.push(`${prefix}${op.line}`);
      // A diff whose last line carries no newline needs the marker, or git
      // rejects the patch as corrupt. Each side gets its own: the old file's
      // final line and the new file's final line are different lines.
      const at = hunkStart + offset;
      const endsBefore = at === lastBeforeOp && !before.trailingNewline;
      const endsAfter = at === lastAfterOp && !after.trailingNewline;
      if (endsBefore || endsAfter) out.push('\\ No newline at end of file');
    }
    cursor = last + 1;
  }

  // A patch is a text file, so its last line ends with a newline whether or not
  // the patched file does. Ending a hunk on a line with no newline makes git
  // call the patch corrupt, and the report would still say `patched`.
  return `${out.join('\n')}\n`;
}
