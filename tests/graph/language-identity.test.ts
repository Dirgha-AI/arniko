/**
 * Language identity mapping boundary (SEM-LANG-041).
 *
 * The identity registry is the one place a language name, alias or extension
 * resolves to the reader that reads it. The tests hold it to the existing
 * maps — rule collections, `--lang` aliases, `LANG_EXTENSIONS` — so a name
 * cannot be added to one and forgotten in another, and they pin the unknown
 * side: an extension or name that maps to nothing stays an explicit unknown,
 * never a fallback parser.
 */

import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walkRepository } from '../../src/graph/indexer.js';
import { LANG_EXTENSIONS, langOf } from '../../src/graph/languages.js';
import { LANG_ALIASES } from '../../src/cli/targets.js';
import { RULE_LANGUAGES } from '../../src/extensions/rules.js';
import {
  IDENTITY_BOUNDARY,
  LANGUAGE_IDENTITIES,
  identityExtensions,
  identityForFile,
  languageIdentity,
} from '../../src/graph/language-identity.js';
import type { Lang } from '../../src/graph/types.js';

describe('the language identity registry', () => {
  it('covers every native language binding', () => {
    const bindings = Object.keys(LANG_EXTENSIONS) as Lang[];
    const covered = new Set(
      LANGUAGE_IDENTITIES.map((identity) => identity.lang).filter((lang): lang is Lang => lang !== null)
    );
    expect([...covered].sort()).toEqual([...bindings].sort());
    for (const identity of LANGUAGE_IDENTITIES) {
      if (identity.lang !== null) expect(bindings).toContain(identity.lang);
    }
  });

  it('gives every identity a unique id, name, alias and extension', () => {
    const seen = new Map<string, string>();
    for (const identity of LANGUAGE_IDENTITIES) {
      expect(identity.name, `${identity.id} name differs from its id`).toBe(identity.id);
      expect(identity.aliases.includes(identity.id), `${identity.id} repeats its id as an alias`).toBe(false);
      expect(new Set(identity.aliases).size, `${identity.id} repeats an alias`).toBe(identity.aliases.length);
      for (const token of [identity.id, ...identity.aliases]) {
        expect(seen.has(token), `${token} is claimed by ${seen.get(token)} and ${identity.id}`).toBe(false);
        seen.set(token, identity.id);
      }
    }
    const extensions = identityExtensions();
    expect(new Set(extensions).size).toBe(extensions.length);
  });

  it('partitions the grammar extensions across identities and maps each back to its binding', () => {
    const claimed = new Set(identityExtensions());
    for (const extensions of Object.values(LANG_EXTENSIONS)) {
      for (const extension of extensions) {
        expect(claimed.has(extension), `${extension} is claimed by no identity`).toBe(true);
      }
    }
    for (const identity of LANGUAGE_IDENTITIES) {
      if (identity.lang === null) continue;
      for (const extension of identity.extensions) {
        expect(LANG_EXTENSIONS[identity.lang], `${identity.id} claims ${extension}`).toContain(extension);
        expect(langOf(`file${extension}`), `${extension} does not map to ${identity.lang}`).toBe(identity.lang);
        expect(identityForFile(`src/file${extension}`)?.id).toBe(identity.id);
      }
    }
  });

  it('resolves an id, canonical name or alias without regard to case', () => {
    expect(languageIdentity('python')?.id).toBe('python');
    expect(languageIdentity('Python')?.id).toBe('python');
    expect(languageIdentity('py')?.id).toBe('python');
    expect(languageIdentity('python3')?.id).toBe('python');
    expect(languageIdentity('C++')?.id).toBe('cpp');
    expect(languageIdentity('c#')?.id).toBe('csharp');
    expect(languageIdentity('golang')?.id).toBe('go');
    expect(languageIdentity('  solidity  ')?.id).toBe('solidity');
    expect(languageIdentity('sol')?.id).toBe('solidity');
    expect(languageIdentity(' LIBSONNET ')?.id).toBe('jsonnet');
    expect(identityForFile('config/app.jsonnet')?.extensions).toEqual(['.jsonnet', '.libsonnet']);
    expect(LANG_ALIASES.libsonnet).toBe('jsonnet');
  });

  it('returns null for a name it does not know, never a default language', () => {
    expect(languageIdentity('cobol')).toBeNull();
    expect(languageIdentity('')).toBeNull();
    expect(languageIdentity('   ')).toBeNull();
  });

  it('maps files by extension and leaves an unknown extension to the caller', () => {
    expect(identityForFile('src/app.ts')?.id).toBe('typescript');
    expect(identityForFile('src/app.tsx')?.id).toBe('typescript');
    expect(identityForFile('src/app.js')?.id).toBe('javascript');
    expect(identityForFile('src/App.jsx')?.id).toBe('jsx');
    expect(identityForFile('lib/native.h')?.id).toBe('cpp');
    expect(identityForFile('tasks/run.rake')?.id).toBe('ruby');
    expect(identityForFile('config/app.json')?.id).toBe('json');
    expect(identityForFile('notes.xyz')).toBeNull();
    expect(identityForFile('README.md')).toBeNull();
  });

  it('agrees with the rule collection languages and the --lang aliases', () => {
    for (const ruleLanguage of RULE_LANGUAGES) {
      const identity = languageIdentity(ruleLanguage.name);
      expect(identity, `rule language ${ruleLanguage.name} has no identity`).not.toBeNull();
      expect(identity?.lang).toBe(ruleLanguage.lang);
      expect(identity?.name).toBe(ruleLanguage.name);
      for (const alias of ruleLanguage.aliases) {
        expect(languageIdentity(alias)?.id, `rule alias ${alias} resolves elsewhere`).toBe(identity?.id);
      }
    }
    for (const [alias, canonical] of Object.entries(LANG_ALIASES)) {
      const identity = languageIdentity(alias);
      expect(identity, `--lang alias ${alias} has no identity`).not.toBeNull();
      expect(identity?.id, `--lang alias ${alias} disagrees with ${canonical}`).toBe(languageIdentity(canonical)?.id);
    }
  });

  it('keeps the boundary sentence: a mapping is not an analysis or maturity claim', () => {
    expect(IDENTITY_BOUNDARY).toContain('no claim about analysis scope, rule inventory or maturity');
  });
});

describe('an unknown extension stays an explicit unknown', () => {
  it('reports a source file with no reader as language_not_modelled, not as parsed', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-identity-'));
    try {
      fs.writeFileSync(path.join(root, 'app.dart'), 'void main() {}\n');
      fs.writeFileSync(path.join(root, 'main.py'), 'print(1)\n');
      const walk = walkRepository(root);
      expect(walk.modelled.map((file) => file.path)).toEqual(['main.py']);
      expect(walk.unanalysed).toEqual([{ path: 'app.dart', reason: 'language_not_modelled' }]);
      expect(identityForFile('app.dart')).toBeNull();
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
