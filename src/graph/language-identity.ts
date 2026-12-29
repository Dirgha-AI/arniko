/**
 * Language identity mapping boundary (SEM-LANG-041).
 *
 * One record per language this build can name, naming the reader a file maps
 * to. It makes no claim about analysis scope, rule inventory or maturity —
 * that is `language-maturity.ts`. An extension or name with no record is an
 * explicit unknown: the walk reports `language_not_modelled`, never a fallback.
 */

import path from 'node:path';
import { LANG_EXTENSIONS, langOf } from './languages.js';
import type { Lang } from './types.js';

/**
 * What reads the files: an `extractor` (native grammar and graph extractor),
 * `infrastructure` (the IaC evaluator, not the code graph) or `data` (a grammar
 * that validates a document with no executable graph).
 */
export type LanguageReader = 'extractor' | 'infrastructure' | 'data';

export interface LanguageIdentity {
  id: string;
  lang: Lang | null;
  name: string;
  aliases: readonly string[];
  /** Extensions the identity maps, lowercase with the leading dot; partitioned across identities. */
  extensions: readonly string[];
  /** Exact file names the identity maps, for languages whose name carries the language. */
  filenames: readonly string[];
  /** The npm package that ships the grammar, or null for an evaluator-only identity. */
  grammar: string | null;
  reader: LanguageReader;
}

/** The sentence every identity surface repeats: a mapping is not a capability claim. */
export const IDENTITY_BOUNDARY =
  'An identity names the reader a file maps to. It makes no claim about analysis scope, rule inventory or maturity.';

interface IdentitySeed {
  id: string;
  lang: Lang | null;
  aliases: readonly string[];
  grammar: string | null;
  extensions?: readonly string[];
  filenames?: readonly string[];
  reader?: LanguageReader;
}

const IDENTITY_SEEDS: readonly IdentitySeed[] = [
  { id: 'typescript', lang: 'ts', aliases: ['ts'], grammar: 'tree-sitter-typescript' },
  { id: 'jsx', lang: 'js', aliases: [], grammar: 'tree-sitter-javascript', extensions: ['.jsx'] },
  { id: 'javascript', lang: 'js', aliases: ['js'], grammar: 'tree-sitter-javascript', extensions: ['.js', '.mjs', '.cjs'] },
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
  { id: 'yaml', lang: 'yaml', aliases: [], grammar: '@tree-sitter-grammars/tree-sitter-yaml' },
  { id: 'html', lang: 'html', aliases: [], grammar: 'tree-sitter-html', reader: 'data' },
  { id: 'r', lang: 'r', aliases: [], grammar: '@davisvaughan/tree-sitter-r' },
  { id: 'lisp', lang: 'lisp', aliases: [], grammar: 'tree-sitter-commonlisp' },
  { id: 'clojure', lang: 'clj', aliases: [], grammar: 'tree-sitter-wasm/clojure' },
  { id: 'scheme', lang: 'scm', aliases: [], grammar: 'tree-sitter-wasm/scheme' },
  { id: 'julia', lang: 'jl', aliases: [], grammar: 'tree-sitter-julia' },
  { id: 'ocaml', lang: 'ml', aliases: [], grammar: 'tree-sitter-ocaml' },
  { id: 'cairo', lang: 'cairo', aliases: [], grammar: null },
  { id: 'circom', lang: 'circom', aliases: [], grammar: null },
  { id: 'jsonnet', lang: 'jsonnet', aliases: [], grammar: null },
  { id: 'solidity', lang: 'sol', aliases: ['sol'], grammar: 'tree-sitter-solidity' },
  { id: 'move', lang: 'move', aliases: ['move-on-aptos', 'move-on-sui'], grammar: 'native:src/graph/parse/move.ts' },
  { id: 'hack', lang: 'hack', aliases: [], grammar: '@mmissey/tree-sitter-hacklang' },
  { id: 'dart', lang: 'dart', aliases: [], grammar: '@sengac/tree-sitter-dart' },
  {
    id: 'terraform',
    lang: null,
    aliases: ['tf'],
    grammar: null,
    extensions: ['.tf', '.tfstate'],
    reader: 'infrastructure',
  },
  {
    id: 'dockerfile',
    lang: null,
    aliases: ['docker'],
    grammar: null,
    extensions: ['.dockerfile'],
    filenames: ['Dockerfile', 'Containerfile'],
    reader: 'infrastructure',
  },
];

/** Every native identity, in one list. The `Lang` union must be covered exactly once. */
export const LANGUAGE_IDENTITIES: readonly LanguageIdentity[] = IDENTITY_SEEDS.map((seed) => ({
  id: seed.id,
  lang: seed.lang,
  name: seed.id,
  aliases: seed.aliases,
  extensions: seed.extensions ?? (seed.lang ? LANG_EXTENSIONS[seed.lang] : []),
  filenames: seed.filenames ?? [],
  grammar: seed.grammar,
  reader: seed.reader ?? 'extractor',
}));

const BY_LANG = new Map<Lang, LanguageIdentity>(
  LANGUAGE_IDENTITIES.filter((identity): identity is LanguageIdentity & { lang: Lang } => identity.lang !== null).map(
    (identity) => [identity.lang, identity]
  )
);

const BY_EXTENSION = new Map<string, LanguageIdentity>();
for (const identity of LANGUAGE_IDENTITIES) {
  for (const extension of identity.extensions) {
    if (!BY_EXTENSION.has(extension)) BY_EXTENSION.set(extension, identity);
  }
}

/**
 * File matchers for identities whose names or suffixes an extension alone cannot
 * express. Each mirrors the reader's own rule: Terraform's `.tf` and state
 * names, and the Dockerfile and Containerfile names with an optional suffix.
 */
const IDENTITY_FILE_MATCHERS: Readonly<Record<string, (file: string) => boolean>> = {
  terraform: (file) => {
    const base = path.basename(file);
    return /\.tf$/i.test(base) || /\.tfstate(\.[^/]*)?$/i.test(base);
  },
  dockerfile: (file) => {
    const base = path.basename(file);
    return (
      (/^(Dockerfile|Containerfile)([-.][A-Za-z0-9._-]+)?$/.test(base) && !/\.dockerignore$/i.test(base)) ||
      /\.dockerfile$/i.test(base)
    );
  },
};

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
 * The identity a file maps to by its name or extension. Null when it maps to no
 * reader, which the walk reports as `language_not_modelled` and a selector
 * refuses; it never falls back to a generic parser.
 */
export function identityForFile(file: string): LanguageIdentity | null {
  for (const identity of LANGUAGE_IDENTITIES) {
    const matcher = IDENTITY_FILE_MATCHERS[identity.id];
    if (matcher?.(file)) return identity;
  }
  const byExtension = BY_EXTENSION.get(path.extname(file).toLowerCase());
  if (byExtension) return byExtension;
  const lang = langOf(file);
  if (!lang) return null;
  return BY_LANG.get(lang) ?? null;
}

/** Every extension a language identity claims, in identity order. */
export function identityExtensions(): string[] {
  return LANGUAGE_IDENTITIES.flatMap((identity) => [...identity.extensions]);
}
