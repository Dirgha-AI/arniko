/**
 * Maven version ordering.
 *
 * Maven does not use SemVer: `1.0` and `1.0.0` are equal, `1.0-SNAPSHOT` sorts
 * below `1.0`, `1.0-rc-1` below `1.0`, `1.0-sp` above it, and an unknown
 * qualifier such as `-incubating` sorts above the release. The algorithm below
 * follows Maven's `ComparableVersion`: a version is a list of items (integers,
 * qualifier strings and nested lists opened by `-`), trailing zero and release
 * items are dropped, and the lists are compared item by item.
 *
 * This matters for OSV's Maven ranges, which are full of `-M1`, `-rc-1`,
 * `Alpha1`, `CR1`, `Final` and `RELEASE` spellings. A SemVer comparator would
 * either refuse them (leaving the package unchecked) or order them wrongly.
 */

export interface MavenVersion {
  raw: string;
  items: MavenItem[];
}

type MavenItem = MavenInt | MavenString | MavenList;

interface MavenInt {
  kind: 'int';
  value: bigint;
}

interface MavenString {
  kind: 'string';
  value: string;
}

interface MavenList {
  kind: 'list';
  items: MavenItem[];
}

const QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const RELEASE_INDEX = String(QUALIFIERS.indexOf(''));
const ALIASES: Record<string, string> = { ga: '', final: '', release: '', cr: 'rc' };

function comparableQualifier(qualifier: string): string {
  const index = QUALIFIERS.indexOf(qualifier);
  return index === -1 ? `${QUALIFIERS.length}-${qualifier}` : String(index);
}

function parseItem(isDigit: boolean, buffer: string, followedByDigit = false): MavenItem {
  if (isDigit) {
    const stripped = buffer.replace(/^0+/, '');
    return { kind: 'int', value: BigInt(stripped === '' ? '0' : stripped) };
  }
  let value = buffer;
  if (followedByDigit && value.length === 1) {
    if (value === 'a') value = 'alpha';
    else if (value === 'b') value = 'beta';
    else if (value === 'm') value = 'milestone';
  }
  return { kind: 'string', value: ALIASES[value] ?? value };
}

function isNull(item: MavenItem): boolean {
  if (item.kind === 'int') return item.value === 0n;
  if (item.kind === 'string') return comparableQualifier(item.value) === RELEASE_INDEX;
  return item.items.length === 0;
}

function normalize(list: MavenList): void {
  for (let index = list.items.length - 1; index >= 0; index -= 1) {
    const last = list.items[index] as MavenItem;
    if (isNull(last)) {
      list.items.splice(index, 1);
    } else if (last.kind !== 'list') {
      break;
    }
  }
}

/** Parses a Maven version string, or returns null when it is empty or not a version. */
export function parseMaven(raw: string): MavenVersion | null {
  const version = raw.trim().toLowerCase();
  // Maven's ComparableVersion accepts any string as a qualifier, which would
  // let the fallback chain read `not-a-version` as a version. A Maven version
  // starts with a digit; anything else is not one.
  if (!/^\d/.test(version)) return null;

  const root: MavenList = { kind: 'list', items: [] };
  const stack: MavenList[] = [root];
  let list = root;
  let isDigit = false;
  let startIndex = 0;

  for (let index = 0; index < version.length; index += 1) {
    const character = version[index] as string;
    if (character === '.') {
      if (index === startIndex) list.items.push({ kind: 'int', value: 0n });
      else list.items.push(parseItem(isDigit, version.slice(startIndex, index)));
      startIndex = index + 1;
    } else if (character === '-') {
      if (index === startIndex) list.items.push({ kind: 'int', value: 0n });
      else list.items.push(parseItem(isDigit, version.slice(startIndex, index)));
      startIndex = index + 1;
      const child: MavenList = { kind: 'list', items: [] };
      list.items.push(child);
      stack.push(child);
      list = child;
    } else if (character >= '0' && character <= '9') {
      if (!isDigit && index > startIndex) {
        list.items.push(parseItem(false, version.slice(startIndex, index), true));
        startIndex = index;
        const child: MavenList = { kind: 'list', items: [] };
        list.items.push(child);
        stack.push(child);
        list = child;
      }
      isDigit = true;
    } else {
      if (isDigit && index > startIndex) {
        list.items.push(parseItem(true, version.slice(startIndex, index)));
        startIndex = index;
        const child: MavenList = { kind: 'list', items: [] };
        list.items.push(child);
        stack.push(child);
        list = child;
      }
      isDigit = false;
    }
  }
  if (version.length > startIndex) {
    list.items.push(parseItem(isDigit, version.slice(startIndex)));
  }
  for (let index = stack.length - 1; index >= 0; index -= 1) normalize(stack[index] as MavenList);
  return { raw, items: root.items };
}

function compareStrings(left: string, right: string): -1 | 0 | 1 {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareItems(left: MavenItem | null, right: MavenItem | null): -1 | 0 | 1 {
  if (left === null) {
    if (right === null) return 0;
    const inverted = compareItems(right, null);
    return inverted === 0 ? 0 : inverted === 1 ? -1 : 1;
  }
  if (right === null) {
    if (left.kind === 'int') return left.value === 0n ? 0 : 1;
    if (left.kind === 'string') return compareStrings(comparableQualifier(left.value), RELEASE_INDEX);
    for (const item of left.items) {
      const result = compareItems(item, null);
      if (result !== 0) return result;
    }
    return 0;
  }
  if (left.kind === 'int') {
    if (right.kind === 'int') return left.value < right.value ? -1 : left.value > right.value ? 1 : 0;
    return 1;
  }
  if (left.kind === 'string') {
    if (right.kind === 'string') return compareStrings(comparableQualifier(left.value), comparableQualifier(right.value));
    return -1;
  }
  if (right.kind === 'int') return -1;
  if (right.kind === 'string') return 1;
  const length = Math.max(left.items.length, right.items.length);
  for (let index = 0; index < length; index += 1) {
    const l = left.items[index] ?? null;
    const r = right.items[index] ?? null;
    const result = l === null ? (r === null ? 0 : compareItems(null, r)) : compareItems(l, r);
    if (result !== 0) return result;
  }
  return 0;
}

/** −1, 0 or 1. Both sides must already have parsed. */
export function compareParsedMaven(a: MavenVersion, b: MavenVersion): -1 | 0 | 1 {
  const length = Math.max(a.items.length, b.items.length);
  for (let index = 0; index < length; index += 1) {
    const left = a.items[index] ?? null;
    const right = b.items[index] ?? null;
    const result = left === null ? (right === null ? 0 : compareItems(null, right)) : compareItems(left, right);
    if (result !== 0) return result;
  }
  return 0;
}
