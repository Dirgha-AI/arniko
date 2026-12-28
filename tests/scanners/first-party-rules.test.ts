/**
 * The first-party rule pack: what it claims, and whether the claims hold when
 * the real engine runs it.
 *
 * Two kinds of assertion, because the pack can fail in two ways.
 *
 * - **Data.** Every rule must declare the class it covers, the CWE and OWASP
 *   mapping a consumer reads, and — where it is weaker than the registry's
 *   equivalent — its own limitation in `metadata`. A pack that shipped a rule
 *   with no stated weakness would be quietly claiming parity.
 * - **Behaviour.** Each class has a planted defect and a corrected version in
 *   both supported languages under `tests/fixtures/rules/`. The unsafe file
 *   must produce a finding from that class and the safe file must produce
 *   none: a rule that fires on the parameterised query is worse than no rule.
 *   These cases skip when opengrep is not installed, and `tests/e2e/toolchain`
 *   is where the CI image proves it has the binary.
 */

import { describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { parse } from 'yaml';
import {
  FIRST_PARTY_CLASSES,
  FIRST_PARTY_CLASSES_BY_LANGUAGE,
  RULE_SOURCES,
  firstPartyRulesDir,
} from '../../src/scanners/ruleSources.js';

const RULES_DIR = firstPartyRulesDir();
const CORPUS = join(__dirname, '../fixtures/rules');

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

const LANGUAGES = new Set([
  'javascript',
  'typescript',
  'python',
  'java',
  'go',
  'ruby',
  'php',
  'c',
  'kotlin',
  'scala',
  'csharp',
  'swift',
]);

/**
 * The markup languages the pack covers, which carry their own classes rather
 * than the shared code set: a YAML workflow and an HTML page are not source
 * files a language-wide injection rule applies to.
 */
const MARKUP_LANGUAGES = new Set(['yaml', 'html']);

const ALL_LANGUAGES = new Set([...LANGUAGES, ...MARKUP_LANGUAGES]);

/**
 * The corpus directory a language's fixtures live in.
 *
 * Three of them are shorter than the language name they hold, which is why this
 * is a map rather than a rule about the directory name.
 */
const CORPUS_DIRS: Readonly<Record<string, string>> = {
  javascript: 'js',
  typescript: 'js',
  python: 'py',
  java: 'java',
  go: 'go',
  ruby: 'rb',
  php: 'php',
  c: 'c',
  kotlin: 'kotlin',
  scala: 'scala',
  csharp: 'cs',
  swift: 'swift',
  yaml: 'yaml',
  html: 'html',
};

interface RuleDocument {
  id: string;
  languages: string[];
  severity: string;
  message: string;
  metadata: Record<string, unknown>;
}

function ruleFiles(): string[] {
  return readdirSync(RULES_DIR)
    .filter((file) => file.endsWith('.yml'))
    .map((file) => join(RULES_DIR, file));
}

function allRules(): Array<{ file: string; rule: RuleDocument }> {
  return ruleFiles().flatMap((file) => {
    const document = parse(readFileSync(file, 'utf8')) as { rules?: RuleDocument[] };
    return (document.rules ?? []).map((rule) => ({ file, rule }));
  });
}

describe('the first-party pack describes itself', () => {
  it('every rule file parses and holds rules', () => {
    const files = ruleFiles();
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const document = parse(readFileSync(file, 'utf8')) as { rules?: RuleDocument[] };
      expect(Array.isArray(document.rules), file).toBe(true);
      expect(document.rules?.length, file).toBeGreaterThan(0);
    }
  });

  it('namespaces every rule id with arniko. and keeps them unique', () => {
    const rules = allRules();
    expect(rules.length).toBeGreaterThanOrEqual(12);
    const ids = rules.map(({ rule }) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^arniko\.[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]+$/);
  });

  it('covers every class it claims, in every language that claims it', () => {
    const rules = allRules();
    for (const language of ALL_LANGUAGES) {
      // The TypeScript rules live in the JavaScript pack, so the map's key is
      // the language family rather than the file extension.
      const family = language === 'typescript' ? 'javascript' : language;
      const claimed = FIRST_PARTY_CLASSES_BY_LANGUAGE[family as keyof typeof FIRST_PARTY_CLASSES_BY_LANGUAGE];
      const inLanguage = rules.filter(({ rule }) => rule.languages.includes(language));
      for (const klass of claimed) {
        const covering = inLanguage.filter(({ rule }) => rule.metadata['arniko.class'] === klass);
        expect(covering.length, `${klass} has no ${language} rule`).toBeGreaterThan(0);
      }
      // And it claims nothing in that language beyond what the map says.
      for (const { rule } of inLanguage) {
        expect(claimed as readonly unknown[], `${rule.id} declares a class ${language} does not claim`).toContain(
          rule.metadata['arniko.class'],
        );
      }
    }
  });

  it('keeps every shared class in every code language, so the shared set stays a floor', () => {
    const rules = allRules();
    for (const klass of FIRST_PARTY_CLASSES) {
      const covering = rules.filter(({ rule }) => rule.metadata['arniko.class'] === klass);
      const languages = new Set(covering.flatMap(({ rule }) => rule.languages));
      for (const language of LANGUAGES) {
        expect(languages.has(language), `${klass} has no ${language} rule`).toBe(true);
      }
    }
  });

  it('carries the mapping and the limitation a consumer needs', () => {
    for (const { file, rule } of allRules()) {
      const label = `${file}: ${rule.id}`;
      expect(rule.message?.trim(), label).toBeTruthy();
      expect(['ERROR', 'WARNING', 'INFO'], label).toContain(rule.severity);
      expect(rule.metadata['cwe'], label).toBeTruthy();
      expect(rule.metadata['owasp'], label).toBeTruthy();
      expect(rule.metadata['category'], label).toBe('security');
      // The honesty requirement: where our rule is weaker than the registry's,
      // the rule says so itself instead of the difference going unrecorded.
      expect(String(rule.metadata['arniko.limitation'] ?? '').trim().length, label).toBeGreaterThan(40);
    }
  });

  it('declares only languages this product analyses', () => {
    for (const { rule } of allRules()) {
      for (const language of rule.languages) expect(ALL_LANGUAGES.has(language), rule.id).toBe(true);
    }
  });

  it('is the source a finding would record, and is licensed for it', () => {
    const source = RULE_SOURCES['arniko-core'];
    expect(source?.origin).toBe('first-party');
    expect(source?.licence.redistributable).toBe(true);
    expect(source?.licence.commercialUse).toBe(true);
    expect(source?.licence.hostable).toBe(true);
    expect(source?.offline).toBe('available');
  });
});

describe.skipIf(!hasBinary('opengrep'))('the pack against its own corpus, with the real engine', () => {
  interface Run {
    results: Array<{ check_id: string; path: string }>;
  }

  function scanTree(): Run {
    // Copied out of `tests/`, which opengrep skips: a case that ran in place
    // would pass because nothing was read, which is the defect this file exists
    // to prevent.
    const tree = mkdtempSync(join(tmpdir(), 'arniko-pack-corpus-'));
    cpSync(CORPUS, tree, { recursive: true });
    const stdout = execFileSync(
      'opengrep',
      ['scan', '--config', RULES_DIR, '--json', '--no-git-ignore', '--quiet', tree],
      { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
    );
    const parsed = JSON.parse(stdout) as Run;
    // A report that is not the engine's is a failure of this test, not a clean run.
    expect(Array.isArray(parsed.results)).toBe(true);
    return parsed;
  }

  it('finds every planted defect and nothing in the corrected version', () => {
    const run = scanTree();
    // The class is the one the rule declares, which is the claim the corpus is
    // checked against. A rule's id middle segment is a convention, not the
    // claim: the Java randomness rule is `arniko.weak-random.java` and covers
    // `weak-randomness`.
    const classOfRule = new Map<string, string>();
    for (const { rule } of allRules()) {
      const declared = rule.metadata['arniko.class'];
      if (typeof declared === 'string') classOfRule.set(rule.id, declared);
    }
    // A scan of a directory reports `rules.first-party.arniko.<class>.<lang>`,
    // so the rule is found by the end of the id rather than the whole of it.
    const ownerOf = (checkId: string): string | undefined =>
      [...classOfRule.keys()].find((id) => checkId === id || checkId.endsWith(`.${id}`));
    const classesByFile = new Map<string, Set<string>>();
    for (const result of run.results) {
      const file = result.path.split('/').pop()!;
      const owner = ownerOf(result.check_id);
      const klass = (owner ? classOfRule.get(owner) : undefined) ?? /arniko\.([a-z0-9-]+)\./.exec(result.check_id)?.[1];
      if (!klass) continue;
      const bucket = classesByFile.get(file) ?? new Set<string>();
      bucket.add(klass);
      classesByFile.set(file, bucket);
    }

    const directories = readdirSync(CORPUS, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name);
    const files = directories.flatMap((language) =>
      readdirSync(join(CORPUS, language)).map((file) => ({ language, file }))
    );

    const unsafe = files.filter(({ file }) => file.includes('.unsafe.'));
    // One planted defect per class per language, counted from the map that says
    // what each language claims: fewer means a language or a class silently
    // dropped out of the corpus, and more means a file claims a class the pack
    // does not.
    const claimed = directories.reduce((total, directory) => {
      const family = Object.keys(CORPUS_DIRS).find((language) => CORPUS_DIRS[language] === directory);
      expect(family, `${directory} is not a language this corpus covers`).toBeTruthy();
      return (
        total +
        (FIRST_PARTY_CLASSES_BY_LANGUAGE[family as keyof typeof FIRST_PARTY_CLASSES_BY_LANGUAGE] ?? []).length
      );
    }, 0);
    expect(unsafe.length).toBe(claimed);
    for (const { file } of unsafe) {
      const klass = file.split('.')[0]!;
      expect(classesByFile.get(file) ?? new Set(), file).toContain(klass);
    }

    // The corrected versions: a rule that fires here is a false positive the
    // pack would ship.
    const safe = files.filter(({ file }) => file.includes('.safe.'));
    expect(safe.length).toBe(unsafe.length);
    for (const { file } of safe) {
      expect([...(classesByFile.get(file) ?? new Set())], file).toEqual([]);
    }
  }, 120_000);
});
