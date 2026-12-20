/**
 * SPDX licence expressions: parsing, normalization and the family a term
 * belongs to.
 *
 * SBOM component data is as messy as the manifests it came from. One lockfile
 * writes `MIT`, another `mit`, a third `Apache 2.0`, and a fourth a deprecated
 * `GPL-2.0+`. A policy cannot be written over the raw strings, so this module
 * reads them into one shape:
 *
 * - the expression is parsed with the SPDX 2.3 grammar (`AND`, `OR`, `WITH`,
 *   parentheses, the `+` operator), with `AND` binding tighter than `OR`;
 * - every licence id is normalized to its canonical SPDX id, aliases and case
 *   folded, deprecated ids replaced by the id SPDX names, and the original is
 *   kept by the caller;
 * - the expression is expanded to its alternatives in disjunctive normal form,
 *   so `MIT OR GPL-3.0-only` is a choice of two, and `(MIT OR GPL-3.0-only) AND
 *   MPL-2.0` is a choice of two conjunctions;
 * - each term carries a family: `permissive`, `weak-copyleft`, `copyleft` or
 *   `unknown`.
 *
 * A malformed expression is not guessed at. The parse returns `valid: false`
 * with one error per problem, at the offset the problem was found, and the
 * caller reports it as a component whose obligations cannot be read.
 */

/** How much obligation a single licence term carries. */
export type LicenseFamily = 'permissive' | 'weak-copyleft' | 'copyleft' | 'unknown';

/** One licence id, optionally narrowed by a `WITH` exception. */
export interface LicenseTerm {
  /** The canonical SPDX id, or the token as written when it is not recognized. */
  id: string;
  /** The id as it appeared in the expression. */
  raw: string;
  family: LicenseFamily;
  /** True when SPDX has deprecated the id and `id` is its replacement. */
  deprecated: boolean;
  /** The `WITH` exception, canonical when recognized. */
  exception: string | null;
  /** True for `LicenseRef-…` and `DocumentRef-…:LicenseRef-…`, which are not list ids. */
  reference: boolean;
}

export type LicenseNode =
  | { kind: 'term'; term: LicenseTerm }
  | { kind: 'and'; left: LicenseNode; right: LicenseNode }
  | { kind: 'or'; left: LicenseNode; right: LicenseNode };

export interface ParsedLicenseExpression {
  /** Exactly what was passed in. */
  original: string;
  /** The canonical expression, or '' when nothing could be parsed. */
  normalized: string;
  valid: boolean;
  /** One sentence per problem, each naming the offset it was found at. */
  errors: string[];
  /** Every distinct term in the expression, first occurrence order. */
  terms: LicenseTerm[];
  /** Disjunctive normal form: one AND-set per way the expression can be satisfied. */
  alternatives: LicenseTerm[][];
}

interface LicenseRecord {
  id: string;
  family: LicenseFamily;
  aliases?: readonly string[];
}

/**
 * The licences this tool has an opinion about.
 *
 * It is a list rather than a rule, because a family inferred from a name is a
 * guess: `BSD-3-Clause` and `SSPL-1.0` both contain digits and dashes, and only
 * the list says which one is permissive. An id that is not here is `unknown`,
 * and an unknown licence is reviewed rather than allowed.
 */
const LICENSES: readonly LicenseRecord[] = [
  // Permissive
  { id: 'MIT', family: 'permissive', aliases: ['MIT License', 'Expat'] },
  {
    id: 'Apache-2.0',
    family: 'permissive',
    aliases: ['Apache 2.0', 'Apache-2', 'Apache 2', 'Apache License 2.0', 'Apache License, Version 2.0'],
  },
  { id: 'BSD-2-Clause', family: 'permissive', aliases: ['BSD-2', 'Simplified BSD'] },
  { id: 'BSD-3-Clause', family: 'permissive', aliases: ['BSD-3', 'New BSD', 'Modified BSD'] },
  { id: 'ISC', family: 'permissive', aliases: ['ISC License'] },
  { id: '0BSD', family: 'permissive' },
  { id: 'Unlicense', family: 'permissive', aliases: ['The Unlicense'] },
  { id: 'CC0-1.0', family: 'permissive', aliases: ['CC0'] },
  { id: 'WTFPL', family: 'permissive' },
  { id: 'Zlib', family: 'permissive' },
  { id: 'BSL-1.0', family: 'permissive', aliases: ['Boost'] },
  { id: 'PSF-2.0', family: 'permissive' },
  { id: 'Python-2.0', family: 'permissive' },
  { id: 'Artistic-2.0', family: 'permissive' },
  { id: 'MIT-0', family: 'permissive' },
  { id: 'BSD-3-Clause-Clear', family: 'permissive' },
  { id: 'CC-BY-4.0', family: 'permissive' },
  { id: 'CC-BY-3.0', family: 'permissive' },
  { id: 'MS-PL', family: 'permissive' },
  { id: 'NCSA', family: 'permissive' },
  { id: 'OpenSSL', family: 'permissive' },
  { id: 'PostgreSQL', family: 'permissive' },
  { id: 'X11', family: 'permissive' },
  { id: 'JSON', family: 'permissive' },
  { id: 'BlueOak-1.0.0', family: 'permissive' },
  { id: 'UPL-1.0', family: 'permissive' },
  { id: 'AFL-3.0', family: 'permissive' },
  { id: 'Zope-2.1', family: 'permissive' },

  // Weak copyleft: file-level or library-level reciprocity, usable behind a
  // boundary when its notice and source obligations are met.
  { id: 'LGPL-2.0-only', family: 'weak-copyleft' },
  { id: 'LGPL-2.0-or-later', family: 'weak-copyleft' },
  { id: 'LGPL-2.1-only', family: 'weak-copyleft' },
  { id: 'LGPL-2.1-or-later', family: 'weak-copyleft' },
  { id: 'LGPL-3.0-only', family: 'weak-copyleft' },
  { id: 'LGPL-3.0-or-later', family: 'weak-copyleft' },
  { id: 'MPL-2.0', family: 'weak-copyleft', aliases: ['MPL 2.0', 'Mozilla Public License 2.0'] },
  { id: 'MPL-1.1', family: 'weak-copyleft' },
  { id: 'EPL-1.0', family: 'weak-copyleft' },
  { id: 'EPL-2.0', family: 'weak-copyleft' },
  { id: 'CDDL-1.0', family: 'weak-copyleft' },
  { id: 'CDDL-1.1', family: 'weak-copyleft' },
  { id: 'CPL-1.0', family: 'weak-copyleft' },
  { id: 'IPL-1.0', family: 'weak-copyleft' },
  { id: 'MS-RL', family: 'weak-copyleft' },

  // Strong copyleft: the whole work inherits the licence when it is distributed.
  { id: 'GPL-2.0-only', family: 'copyleft' },
  { id: 'GPL-2.0-or-later', family: 'copyleft' },
  { id: 'GPL-3.0-only', family: 'copyleft' },
  { id: 'GPL-3.0-or-later', family: 'copyleft' },
  { id: 'AGPL-1.0-only', family: 'copyleft' },
  { id: 'AGPL-3.0-only', family: 'copyleft' },
  { id: 'AGPL-3.0-or-later', family: 'copyleft' },
  { id: 'SSPL-1.0', family: 'copyleft' },
  { id: 'EUPL-1.1', family: 'copyleft' },
  { id: 'EUPL-1.2', family: 'copyleft' },
  { id: 'OSL-1.0', family: 'copyleft' },
  { id: 'OSL-2.0', family: 'copyleft' },
  { id: 'OSL-2.1', family: 'copyleft' },
  { id: 'OSL-3.0', family: 'copyleft' },
  { id: 'CC-BY-SA-3.0', family: 'copyleft' },
  { id: 'CC-BY-SA-4.0', family: 'copyleft' },
  { id: 'Sleepycat', family: 'copyleft' },
  { id: 'QPL-1.0', family: 'copyleft' },
  { id: 'RPL-1.5', family: 'copyleft' },
];

/**
 * Ids SPDX has retired, and the id it names instead.
 *
 * Only bare ids are here. A deprecated id with a `+` is handled by the `+` rule,
 * and the old `GPL-2.0-with-classpath-exception` forms are whole expressions,
 * read before tokenizing.
 */
const DEPRECATED_IDS: ReadonlyMap<string, string> = new Map([
  ['gpl-2.0', 'GPL-2.0-only'],
  ['gpl-3.0', 'GPL-3.0-only'],
  ['lgpl-2.0', 'LGPL-2.0-only'],
  ['lgpl-2.1', 'LGPL-2.1-only'],
  ['lgpl-3.0', 'LGPL-3.0-only'],
  ['agpl-1.0', 'AGPL-1.0-only'],
  ['agpl-3.0', 'AGPL-3.0-only'],
]);

/** Exceptions this tool can name. An unrecognized one is kept as written. */
const EXCEPTIONS: readonly string[] = [
  'Autoconf-exception-2.0',
  'Autoconf-exception-3.0',
  'Bison-exception-2.2',
  'Classpath-exception-2.0',
  'Font-exception-2.0',
  'GCC-exception-2.0',
  'GCC-exception-3.1',
  'LLVM-exception',
  'Linux-syscall-note',
  'OpenSSL-exception',
  'Qt-GPL-exception-1.0',
  'Universal-FOSS-exception-1.0',
  'WxWindows-exception-3.1',
];

/**
 * Whole expressions a manifest writes, read before tokenizing.
 *
 * These are not single ids: `Apache License 2.0` would otherwise tokenize as
 * three ids with no operator, and `GPL-2.0-with-classpath-exception` is one
 * retired id that SPDX now writes as an expression.
 */
const EXPRESSION_ALIASES: ReadonlyMap<string, string> = new Map([
  ['mit/x11', 'MIT'],
  ['apache 2.0', 'Apache-2.0'],
  ['apache-2', 'Apache-2.0'],
  ['apache 2', 'Apache-2.0'],
  ['apache license 2.0', 'Apache-2.0'],
  ['apache license, version 2.0', 'Apache-2.0'],
  ['isc license', 'ISC'],
  ['the unlicense', 'Unlicense'],
  ['mpl 2.0', 'MPL-2.0'],
  ['gplv2', 'GPL-2.0-only'],
  ['gpl2', 'GPL-2.0-only'],
  ['gpl-2', 'GPL-2.0-only'],
  ['gplv3', 'GPL-3.0-only'],
  ['gpl3', 'GPL-3.0-only'],
  ['gpl-3', 'GPL-3.0-only'],
  ['lgplv2.1', 'LGPL-2.1-only'],
  ['lgpl-2.1', 'LGPL-2.1-only'],
  ['lgplv3', 'LGPL-3.0-only'],
  ['lgpl-3', 'LGPL-3.0-only'],
  ['agplv3', 'AGPL-3.0-only'],
  ['agpl-3', 'AGPL-3.0-only'],
  ['unlicensed', 'LicenseRef-Proprietary'],
  ['proprietary', 'LicenseRef-Proprietary'],
  ['gpl-2.0-with-classpath-exception', 'GPL-2.0-only WITH Classpath-exception-2.0'],
  ['gpl-2.0-with-autoconf-exception', 'GPL-2.0-only WITH Autoconf-exception-2.0'],
  ['gpl-2.0-with-gcc-exception', 'GPL-2.0-only WITH GCC-exception-2.0'],
  ['gpl-3.0-with-gcc-exception', 'GPL-3.0-only WITH GCC-exception-3.1'],
]);

/** Prefix rules for a canonical-looking id the list above does not name. */
const COPYLEFT_PREFIXES = ['gpl-', 'agpl-', 'sspl-', 'eupl-', 'osl-', 'cc-by-sa-', 'sleepycat', 'qpl-', 'rpl-'];
const WEAK_PREFIXES = ['lgpl-', 'mpl-', 'epl-', 'cddl-', 'cpl-', 'ipl-', 'ms-rl'];

const byLowerId = new Map<string, LicenseRecord>();
const byAlias = new Map<string, string>();
for (const record of LICENSES) {
  byLowerId.set(record.id.toLowerCase(), record);
  for (const alias of record.aliases ?? []) byAlias.set(alias.toLowerCase(), record.id);
}

const exceptionsByLower = new Map(EXCEPTIONS.map((id) => [id.toLowerCase(), id]));

/** The family an id belongs to, by list first and by prefix only as a last resort. */
export function familyOf(id: string): LicenseFamily {
  const record = byLowerId.get(id.toLowerCase());
  if (record) return record.family;
  const lower = id.toLowerCase();
  if (COPYLEFT_PREFIXES.some((prefix) => lower.startsWith(prefix))) return 'copyleft';
  if (WEAK_PREFIXES.some((prefix) => lower.startsWith(prefix))) return 'weak-copyleft';
  return 'unknown';
}

export interface NormalizedLicenseId {
  id: string;
  family: LicenseFamily;
  deprecated: boolean;
  reference: boolean;
}

/**
 * One id, canonical.
 *
 * Order matters: the `+` operator is read first because it is a suffix on
 * whatever came before it, then the canonical list, then the deprecated list,
 * then aliases. The marker on a `LicenseRef-` is canonicalized but its suffix is
 * kept exactly, because the suffix is the only identity it has.
 */
export function normalizeLicenseId(raw: string): NormalizedLicenseId {
  const text = raw.trim();
  if (text === '') return { id: '', family: 'unknown', deprecated: false, reference: false };

  const lower = text.toLowerCase();
  if (lower === 'none' || lower === 'noassertion') {
    return { id: lower === 'none' ? 'NONE' : 'NOASSERTION', family: 'unknown', deprecated: false, reference: false };
  }

  if (lower.startsWith('licenseref-') || lower.startsWith('documentref-')) {
    const id = text.replace(/^documentref-/i, 'DocumentRef-').replace(/licenseref-/i, 'LicenseRef-');
    return { id, family: 'unknown', deprecated: false, reference: true };
  }

  if (text.endsWith('+')) {
    const base = normalizeLicenseId(text.slice(0, -1));
    const id = base.id.endsWith('-only') ? `${base.id.slice(0, -'-only'.length)}-or-later` : `${base.id}+`;
    return { id, family: base.family, deprecated: true, reference: base.reference };
  }

  const canonical = byLowerId.get(lower);
  if (canonical) return { id: canonical.id, family: canonical.family, deprecated: false, reference: false };

  const replacement = DEPRECATED_IDS.get(lower);
  if (replacement) {
    return { id: replacement, family: familyOf(replacement), deprecated: true, reference: false };
  }

  const alias = byAlias.get(lower);
  if (alias) return { id: alias, family: familyOf(alias), deprecated: false, reference: false };

  const whole = EXPRESSION_ALIASES.get(lower);
  if (whole !== undefined && !whole.includes(' ')) return normalizeLicenseId(whole);

  return { id: text, family: familyOf(text), deprecated: false, reference: false };
}

/** The canonical exception id, or the token as written when it is not one. */
export function normalizeException(raw: string): string {
  return exceptionsByLower.get(raw.trim().toLowerCase()) ?? raw.trim();
}

/** An expression that does not follow the SPDX grammar. */
export class SpdxSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpdxSyntaxError';
  }
}

type TokenType = 'id' | 'and' | 'or' | 'with' | 'lparen' | 'rparen';

interface Token {
  type: TokenType;
  value: string;
  start: number;
}

const WORD = /[A-Za-z0-9.+:_-]/;

function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  while (index < text.length) {
    const char = text[index] ?? '';
    if (/\s/.test(char)) {
      index += 1;
      continue;
    }
    if (char === '(') {
      tokens.push({ type: 'lparen', value: char, start: index });
      index += 1;
      continue;
    }
    if (char === ')') {
      tokens.push({ type: 'rparen', value: char, start: index });
      index += 1;
      continue;
    }
    if (WORD.test(char)) {
      let end = index;
      while (end < text.length && WORD.test(text[end] ?? '')) end += 1;
      const word = text.slice(index, end);
      const lower = word.toLowerCase();
      if (lower === 'and' || lower === 'or' || lower === 'with') {
        tokens.push({ type: lower, value: word, start: index });
      } else {
        tokens.push({ type: 'id', value: word, start: index });
      }
      index = end;
      continue;
    }
    throw new SpdxSyntaxError(`unexpected character "${char}" at offset ${index}`);
  }
  return tokens;
}

class Parser {
  private index = 0;

  constructor(
    private readonly tokens: Token[],
    private readonly text: string,
  ) {}

  private peek(): Token | undefined {
    return this.tokens[this.index];
  }

  private next(): Token | undefined {
    const token = this.tokens[this.index];
    this.index += 1;
    return token;
  }

  private expectId(context: string): Token {
    const token = this.next();
    if (!token) {
      throw new SpdxSyntaxError(
        `${context}: the expression ends at offset ${this.text.length} where a license id was expected`,
      );
    }
    if (token.type !== 'id') {
      throw new SpdxSyntaxError(`${context}: expected a license id at offset ${token.start}, found "${token.value}"`);
    }
    return token;
  }

  parse(): LicenseNode {
    if (this.tokens.length === 0) throw new SpdxSyntaxError('the expression is empty');
    const node = this.parseOr();
    const leftover = this.peek();
    if (leftover) {
      if (leftover.type === 'id') {
        throw new SpdxSyntaxError(
          `unexpected "${leftover.value}" at offset ${leftover.start}: two license ids need AND or OR between them`,
        );
      }
      if (leftover.type === 'rparen') {
        throw new SpdxSyntaxError(`")" at offset ${leftover.start} has no matching "("`);
      }
      throw new SpdxSyntaxError(`unexpected "${leftover.value}" at offset ${leftover.start}: it has no left operand`);
    }
    return node;
  }

  private parseOr(): LicenseNode {
    let left = this.parseAnd();
    for (;;) {
      const token = this.peek();
      if (token?.type !== 'or') return left;
      this.next();
      const right = this.parseAnd();
      left = { kind: 'or', left, right };
    }
  }

  private parseAnd(): LicenseNode {
    let left = this.parseWith();
    for (;;) {
      const token = this.peek();
      if (token?.type !== 'and') return left;
      this.next();
      const right = this.parseWith();
      left = { kind: 'and', left, right };
    }
  }

  private parseWith(): LicenseNode {
    const base = this.parsePrimary();
    const token = this.peek();
    if (token?.type !== 'with') return base;
    this.next();
    if (base.kind !== 'term') {
      throw new SpdxSyntaxError(
        `"WITH" at offset ${token.start} applies to one license id, but its left side is a compound expression`,
      );
    }
    const exceptionToken = this.expectId(`"WITH" at offset ${token.start}`);
    return {
      kind: 'term',
      term: { ...base.term, exception: normalizeException(exceptionToken.value) },
    };
  }

  private parsePrimary(): LicenseNode {
    const token = this.next();
    if (!token) {
      throw new SpdxSyntaxError(
        `the expression ends at offset ${this.text.length} where a license id was expected`,
      );
    }
    if (token.type === 'lparen') {
      const inner = this.parseOr();
      const close = this.next();
      if (!close) throw new SpdxSyntaxError(`"(" at offset ${token.start} is never closed`);
      if (close.type !== 'rparen') {
        throw new SpdxSyntaxError(`expected ")" at offset ${close.start}, found "${close.value}"`);
      }
      return inner;
    }
    if (token.type === 'rparen') {
      throw new SpdxSyntaxError(`")" at offset ${token.start} has no matching "("`);
    }
    if (token.type !== 'id') {
      throw new SpdxSyntaxError(`expected a license id at offset ${token.start}, found "${token.value}"`);
    }
    const normalized = normalizeLicenseId(token.value);
    return {
      kind: 'term',
      term: {
        id: normalized.id,
        raw: token.value,
        family: normalized.family,
        deprecated: normalized.deprecated,
        exception: null,
        reference: normalized.reference,
      },
    };
  }
}

function render(node: LicenseNode): string {
  switch (node.kind) {
    case 'term':
      return node.term.exception ? `${node.term.id} WITH ${node.term.exception}` : node.term.id;
    case 'and': {
      const left = node.left.kind === 'or' ? `(${render(node.left)})` : render(node.left);
      const right = node.right.kind === 'or' ? `(${render(node.right)})` : render(node.right);
      return `${left} AND ${right}`;
    }
    case 'or':
      return `${render(node.left)} OR ${render(node.right)}`;
  }
}

function collectTerms(node: LicenseNode, out: LicenseTerm[]): void {
  switch (node.kind) {
    case 'term':
      out.push(node.term);
      return;
    case 'and':
    case 'or':
      collectTerms(node.left, out);
      collectTerms(node.right, out);
      return;
  }
}

/** More alternatives than this is treated as unreadable rather than judged in part. */
const ALTERNATIVE_LIMIT = 64;

function keyOf(term: LicenseTerm): string {
  return `${term.id}${term.exception ? ` WITH ${term.exception}` : ''}`;
}

function alternativesOf(node: LicenseNode): LicenseTerm[][] {
  switch (node.kind) {
    case 'term':
      return [[node.term]];
    case 'or':
      return [...alternativesOf(node.left), ...alternativesOf(node.right)];
    case 'and': {
      const left = alternativesOf(node.left);
      const right = alternativesOf(node.right);
      if (left.length * right.length > ALTERNATIVE_LIMIT) {
        throw new SpdxSyntaxError(
          `the expression expands to more than ${ALTERNATIVE_LIMIT} alternatives, which is more than this reader judges`,
        );
      }
      const out: LicenseTerm[][] = [];
      for (const a of left) for (const b of right) out.push([...a, ...b]);
      return out;
    }
  }
}

function dedupeAlternatives(alternatives: LicenseTerm[][]): LicenseTerm[][] {
  const seen = new Set<string>();
  const out: LicenseTerm[][] = [];
  for (const alternative of alternatives) {
    const sorted = [...alternative].sort((a, b) => keyOf(a).localeCompare(keyOf(b)));
    const key = sorted.map(keyOf).join(' AND ');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(sorted);
  }
  return out;
}

/** A term set as it is written: `A AND (B OR C)` alternatives render as `A AND B`. */
export function renderAlternative(terms: readonly LicenseTerm[]): string {
  return terms.map(keyOf).join(' AND ');
}

/**
 * The family of one AND-set.
 *
 * Strong copyleft wins over everything, because it is the obligation that
 * cannot be discharged by anything else in the set. Unknown comes next: a set
 * with an unread term has obligations nobody has read yet. Weak copyleft then
 * beats permissive.
 */
export function alternativeFamily(terms: readonly LicenseTerm[]): LicenseFamily {
  let family: LicenseFamily = 'permissive';
  for (const term of terms) {
    if (term.family === 'copyleft') return 'copyleft';
    if (term.family === 'unknown') family = 'unknown';
    else if (term.family === 'weak-copyleft' && family === 'permissive') family = 'weak-copyleft';
  }
  return family;
}

const FAMILY_RANK: Record<LicenseFamily, number> = {
  permissive: 0,
  'weak-copyleft': 1,
  unknown: 2,
  copyleft: 3,
};

/**
 * The family of the best alternative.
 *
 * An `OR` is a choice, so `MIT OR GPL-3.0-only` is usable under MIT and the
 * component is not called copyleft. The policy still sees every alternative,
 * and can refuse the choice if it wants to.
 */
export function bestAlternativeFamily(alternatives: readonly (readonly LicenseTerm[])[]): LicenseFamily {
  let best: LicenseFamily = 'unknown';
  let bestRank = Number.POSITIVE_INFINITY;
  for (const alternative of alternatives) {
    const family = alternativeFamily(alternative);
    const rank = FAMILY_RANK[family];
    if (rank < bestRank) {
      best = family;
      bestRank = rank;
    }
  }
  return best;
}

/**
 * Parses one expression. Never throws: a malformed expression comes back with
 * `valid: false`, an empty normalized form, and the errors that say why.
 */
export function parseSpdxExpression(original: string): ParsedLicenseExpression {
  const trimmed = original.trim();
  const aliased = EXPRESSION_ALIASES.get(trimmed.toLowerCase().replace(/\s+/g, ' ')) ?? trimmed;

  let node: LicenseNode;
  try {
    const tokens = tokenize(aliased);
    node = new Parser(tokens, aliased).parse();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { original, normalized: '', valid: false, errors: [message], terms: [], alternatives: [] };
  }

  let alternatives: LicenseTerm[][];
  try {
    alternatives = dedupeAlternatives(alternativesOf(node));
    if (alternatives.length > ALTERNATIVE_LIMIT) {
      throw new SpdxSyntaxError(
        `the expression expands to ${alternatives.length} alternatives, which is more than the ${ALTERNATIVE_LIMIT} this reader judges`,
      );
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { original, normalized: render(node), valid: false, errors: [message], terms: termsOf(node), alternatives: [] };
  }

  return {
    original,
    normalized: render(node),
    valid: true,
    errors: [],
    terms: termsOf(node),
    alternatives,
  };
}

function termsOf(node: LicenseNode): LicenseTerm[] {
  const terms: LicenseTerm[] = [];
  collectTerms(node, terms);
  const seen = new Map<string, LicenseTerm>();
  for (const term of terms) if (!seen.has(keyOf(term))) seen.set(keyOf(term), term);
  return [...seen.values()];
}
