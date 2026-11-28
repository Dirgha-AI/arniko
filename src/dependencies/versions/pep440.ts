/**
 * PEP 440 ordering.
 *
 * The rule that makes this worth writing rather than approximating: a release
 * and its pre-release do not sort next to each other by string, and `1.0` is
 * greater than `1.0rc1` but *less* than `1.0.post1`, while `1.0.dev1` is less
 * than every one of them. A matcher that gets this wrong reports a fixed
 * version as affected or an affected one as fixed, and no test that only checks
 * the finding's presence would notice.
 *
 * Ordering follows the specification's comparison algorithm: epoch, then
 * release padded with zeros, then the pre/post/dev keys, then the local
 * segment.
 */

export interface Pep440Value {
  raw: string;
  epoch: number;
  release: number[];
  /** The normalised pre-release: `a`, `b` or `rc`, with its number. */
  pre: { letter: 'a' | 'b' | 'rc'; number: number } | null;
  post: number | null;
  dev: number | null;
  /** Local segments, kept only because a local version sorts above its public form. */
  local: Array<string | number> | null;
}

const PATTERN = new RegExp(
  '^v?' +
    '(?:(\\d+)!)?' + // epoch
    '(\\d+(?:\\.\\d+)*)' + // release
    '(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\\d+)?)?' + // pre-release
    '(?:-(\\d+)|[-_.]?(post|rev|r)[-_.]?(\\d+)?)?' + // post-release
    '(?:[-_.]?(dev)[-_.]?(\\d+)?)?' + // developmental release
    '(?:\\+([0-9A-Za-z.-]+))?$', // local
  'i',
);

const PRE_LETTERS: Record<string, 'a' | 'b' | 'rc'> = {
  a: 'a',
  alpha: 'a',
  b: 'b',
  beta: 'b',
  c: 'rc',
  rc: 'rc',
  pre: 'rc',
  preview: 'rc',
};

export function parsePep440(raw: string): Pep440Value | null {
  const match = PATTERN.exec(raw.trim());
  if (!match?.[2]) return null;

  const release = match[2].split('.').map(Number);
  if (release.some((part) => !Number.isSafeInteger(part))) return null;

  const preLabel = match[3]?.toLowerCase();
  const pre = preLabel
    ? { letter: PRE_LETTERS[preLabel] as 'a' | 'b' | 'rc', number: match[4] === undefined ? 0 : Number(match[4]) }
    : null;

  let post: number | null = null;
  if (match[5] !== undefined) post = Number(match[5]);
  else if (match[6] !== undefined) post = match[7] === undefined ? 0 : Number(match[7]);

  const dev = match[8] !== undefined ? (match[9] === undefined ? 0 : Number(match[9])) : null;

  const local = match[10]
    ? match[10]
        .toLowerCase()
        .split(/[.-]/)
        .map((segment) => (/^\d+$/.test(segment) ? Number(segment) : segment))
    : null;

  return { raw, epoch: match[1] === undefined ? 0 : Number(match[1]), release, pre, post, dev, local };
}

const PRE_RANK: Record<'a' | 'b' | 'rc', number> = { a: 0, b: 1, rc: 2 };

export function compareParsedPep440(a: Pep440Value, b: Pep440Value): -1 | 0 | 1 {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;

  const releaseLength = Math.max(a.release.length, b.release.length);
  for (let index = 0; index < releaseLength; index += 1) {
    const left = a.release[index] ?? 0;
    const right = b.release[index] ?? 0;
    if (left !== right) return left < right ? -1 : 1;
  }

  const pre = comparePreKey(a, b);
  if (pre !== 0) return pre;

  const postLeft = a.post === null ? -1 : a.post;
  const postRight = b.post === null ? -1 : b.post;
  if (postLeft !== postRight) return postLeft < postRight ? -1 : 1;

  // A developmental release sorts before the release it leads to.
  const devLeft = a.dev === null ? Number.POSITIVE_INFINITY : a.dev;
  const devRight = b.dev === null ? Number.POSITIVE_INFINITY : b.dev;
  if (devLeft !== devRight) return devLeft < devRight ? -1 : 1;

  return compareLocal(a.local, b.local);
}

/**
 * The pre-release key, which is where PEP 440's shape shows: with no pre and no
 * post, a dev release sorts first; with no pre otherwise, the final release
 * sorts last.
 */
function comparePreKey(a: Pep440Value, b: Pep440Value): -1 | 0 | 1 {
  const key = (value: Pep440Value): number[] => {
    if (value.pre) return [PRE_RANK[value.pre.letter], value.pre.number];
    if (value.post === null && value.dev !== null) return [-1, 0];
    return [3, 0];
  };
  const left = key(a);
  const right = key(b);
  for (let index = 0; index < 2; index += 1) {
    const l = left[index] as number;
    const r = right[index] as number;
    if (l !== r) return l < r ? -1 : 1;
  }
  return 0;
}

/**
 * Local segments: a version with no local form sorts below the same version
 * with one, and a missing segment inside a local form sorts below a present one.
 */
function compareLocal(a: Array<string | number> | null, b: Array<string | number> | null): -1 | 0 | 1 {
  if (a === null && b === null) return 0;
  if (a === null) return -1;
  if (b === null) return 1;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const left = a[index];
    const right = b[index];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    const leftNumeric = typeof left === 'number';
    const rightNumeric = typeof right === 'number';
    if (leftNumeric && rightNumeric) {
      if (left !== right) return (left as number) < (right as number) ? -1 : 1;
      continue;
    }
    // An integer segment sorts above a string one.
    if (leftNumeric) return 1;
    if (rightNumeric) return -1;
    if (left !== right) return (left as string) < (right as string) ? -1 : 1;
  }
  return 0;
}
