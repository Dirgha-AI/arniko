/**
 * Language identity mapping boundary (SEM-LANG-041).
 *
 * One record per language this build can name. The record says which reader a
 * file maps to: the tree-sitter grammar and extractor for a source language, or
 * the IaC evaluator for an infrastructure file. It makes no claim about
 * analysis scope, rule inventory or maturity — that is the maturity model's job
 * (`language-maturity.ts`), and a label here never implies one.
 *
 * An extension or name that maps to no record is an explicit unknown. The walk
 * reports it as `language_not_modelled`; a selector refuses it with the known
 * names; nothing falls back to a generic parser.
 */

import { LANG_EXTENSIONS, langOf } from './languages.js';
import type { Lang } from './types.js';

/**
 * What reads the files of a language identity.
 *
 * `extractor` — a native tree-sitter grammar and graph extractor.
 * `infrastructure` — the IaC parser and check evaluator, not the code graph.
 * `data` — a grammar that validates the document; no executable graph.
 */
export type LanguageReader = 'extractor' | 'infrastructure' | 'data';

export interface LanguageIdentity {
  /** Public id: the lowercase name selectors, reports and the maturity registry use. */
  id: string;
  /** The graph extractor binding this identity maps to; null when no extractor reads it. */
  lang: Lang | null;
  /** The canonical name accepted by `--lang` and rule collections. */
  name: string;
  /** Other names accepted for the same identity, lowercase. */
  aliases: readonly string[];
  /** Extensions the identity maps, lowercase with the leading dot, from `LANG_EXTENSIONS`. */
  extensions: readonly string[];
  /** The npm package that ships the grammar, or null for an evaluator-only identity. */
  grammar: string | null;
  /** What kind of reader reads these files. */
  reader: LanguageReader;
}

/** The sentence every identity surface repeats: a mapping is not a capability claim. */
export const IDENTITY_BOUNDARY =
  'An identity names the reader a file maps to. It makes no claim about analysis scope, rule inventory or maturity.';

interface IdentitySeed {
  id: string;
  lang: Lang;
  aliases: readonly string[];
  grammar: string;
  reader?: LanguageReader;
}

const IDENTITY_SEEDS: readonly IdentitySeed[] = [
  { id: 'typescript', lang: 'ts', aliases: ['ts'], grammar: 'tree-sitter-typescript' },
  { id: 'javascript', lang: 'js', aliases: ['js'], grammar: 'tree-sitter-javascript' },
  { id: 'python', lang: 'py', aliases: ['py', 'python3'], grammar: 'tree-sitter-python' },
  { id: 'java', lang: 'java', aliases: [], grammar: 'tree-sitter-java' },
  { id: 'kotlin', lang: 'kt', aliases: ['kt'], grammar: '@tree-sitter-grammars/tree-sitter-kotlin' },
  { id: 'scala', lang: 'scala', aliases: [], grammar: 'tree-sitter-scala' },
  { id: 'go', lang: 'go', aliases: ['golang'], grammar: 'tree-sitter-go' },
  { id: 'ruby', lang: 'rb', aliases: ['rb'], grammar: 'tree-sitter-ruby' },
  { id: 'php', lang: 'php', aliases: [], grammar: 'tree-sitter-php' },
  { id: 'c', lang: 'c', aliases: [], grammar: 'tree-sitter-c' },
  { id: 'cpp', lang: 'cpp', aliases: ['c++'], grammar: 'tree-sitter-cpp' },
  { id: 'csharp', lang: 'cs', aliases: ['c#', 'cs'], grammar: 'tree-sitter-c-sharp' },
  { id: 'swift', lang: 'swift', aliases: [], grammar: 'tree-sitter-swift' },
  { id: 'rust', lang: 'rs', aliases: ['rs'], grammar: 'tree-sitter-rust' },
  { id: 'bash', lang: 'sh', aliases: ['sh'], grammar: 'tree-sitter-bash' },
  { id: 'lua', lang: 'lua', aliases: [], grammar: '@tree-sitter-grammars/tree-sitter-lua' },
  { id: 'json', lang: 'json', aliases: [], grammar: 'tree-sitter-json', reader: 'data' },
  { id: 'xml', lang: 'xml', aliases: [], grammar: '@tree-sitter-grammars/tree-sitter-xml', reader: 'data' },
  { id: 'solidity', lang: 'sol', aliases: ['sol'], grammar: 'tree-sitter-solidity' },
];

/** Every native identity, in one list. The `Lang` union must be covered exactly once. */
export const LANGUAGE_IDENTITIES: readonly LanguageIdentity[] = IDENTITY_SEEDS.map((seed) => ({
  id: seed.id,
  lang: seed.lang,
  name: seed.id,
  aliases: seed.aliases,
  extensions: LANG_EXTENSIONS[seed.lang],
  grammar: seed.grammar,
  reader: seed.reader ?? 'extractor',
}));

const BY_LANG = new Map<Lang, LanguageIdentity>(
  LANGUAGE_IDENTITIES.filter((identity): identity is LanguageIdentity & { lang: Lang } => identity.lang !== null).map(
    (identity) => [identity.lang, identity]
  )
);

/** Resolve a language id, canonical name or alias, case-insensitively. Null when unknown. */
export function languageIdentity(name: string): LanguageIdentity | null {
  const needle = name.trim().toLowerCase();
  if (needle.length === 0) return null;
  return (
    LANGUAGE_IDENTITIES.find(
      (identity) => identity.id === needle || identity.name === needle || identity.aliases.includes(needle)
    ) ?? null
  );
}

/**
 * The identity a file maps to by its extension. Null when the extension maps to
 * no reader, which the walk reports as `language_not_modelled` and a selector
 * refuses; it never falls back to a generic parser.
 */
export function identityForFile(file: string): LanguageIdentity | null {
  const lang = langOf(file);
  if (!lang) return null;
  return BY_LANG.get(lang) ?? null;
}

/** Every extension a language identity claims, in identity order. */
export function identityExtensions(): string[] {
  return LANGUAGE_IDENTITIES.flatMap((identity) => [...identity.extensions]);
}
