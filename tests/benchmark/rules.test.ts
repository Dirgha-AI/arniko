/**
 * Every rule in the packs we ship, against three fixtures it has to tell apart.
 *
 * The pack is the part of Arniko a reader is asked to trust: a finding is a
 * claim, and the claim is only worth what the rule behind it is worth. So each
 * rule carries the same triple the corpus uses — a `vulnerable/` file that must
 * fire, a `safe/` twin of the same code with the weakness removed that must not,
 * and a `negative/` file that looks wrong and is not. The negative is the one
 * that matters most: a rule that fires on a string that merely names a weak
 * algorithm is a grep with a severity, and this is where that is caught.
 *
 * Which pack a fixture belongs to is the file's stem under `benchmark/rules/`;
 * which rule inside it is the last segment of the rule's id. Both are asserted
 * rather than assumed, and a rule with no fixtures fails this suite instead of
 * skipping — a rule nobody tested is a rule nobody can cite.
 *
 * Runs only where opengrep is installed, which is the testbed image and CI's
 * testbed leg; that skip is reported by vitest by name, never silently green.
 */

import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { parseRuleRoots } from '../../src/benchmark/cli.js';
import { existsSync, mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { materialiseRules, readPackHeader } from '../../src/benchmark/fixtures.js';
import { readSuite } from '../../src/benchmark/suite.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const RULES = join(REPO, 'benchmark', 'rules');
const FIXTURES = join(RULES, 'fixtures');

interface Rule {
  id: string;
  languages: string[];
  pack: string;
}

/** The packs under `benchmark/rules`, parsed just far enough to find their rules. */
function packs(): Array<{ stem: string; file: string; packId: string; version: string; rules: Rule[] }> {
  return readdirSync(RULES)
    .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'))
    .sort()
    .map((name) => {
      const file = join(RULES, name);
      const text = readFileSync(file, 'utf8');
      const packId = /^\s*#\s*pack:\s*(\S+)\s*$/m.exec(text)?.[1] ?? '';
      const version = /^\s*#\s*version:\s*(\S+)\s*$/m.exec(text)?.[1] ?? '';
      const rules: Rule[] = [];
      const blocks = text.split(/^\s*-\s+id:\s*/m).slice(1);
      for (const block of blocks) {
        const id = block.split('\n', 1)[0]?.trim() ?? '';
        const languages = /^\s*languages:\s*\[([^\]]*)\]\s*$/m.exec(block)?.[1];
        rules.push({ id, languages: (languages ?? '').split(',').map((entry) => entry.trim()).filter(Boolean).length > 0 ? (languages ?? '').split(',').map((entry) => entry.trim()) : ['<none declared>'], pack: name.replace(/\.ya?ml$/, '') });
      }
      return { stem: name.replace(/\.ya?ml$/, ''), file, packId, version, rules };
    });
}

function suffix(id: string): string {
  const parts = id.split('.');
  return parts[parts.length - 1] ?? id;
}

const hasBinary = (name: string): boolean => {
  const probe = spawnSync(name, ['--version'], { encoding: 'utf8' });
  return !probe.error && probe.status === 0;
};

const HAS_OPENGREP = hasBinary('opengrep');

interface Finding {
  check_id: string;
  path: string;
}

/** Every non-empty file under a directory, so a placeholder is not mistaken for a fixture. */
function filesIn(directory: string): string[] {
  if (!existsSync(directory)) return [];
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (statSync(path).isDirectory()) found.push(...filesIn(path));
    else if (statSync(path).size > 0) found.push(path);
  }
  return found;
}

/**
 * Which fixture a finding landed in: `<pack>/<rule>/<kind>/<file>`.
 *
 * Classified on the path segments rather than on a substring, because a
 * substring test for `crypto-java/safe` never matches
 * `fixtures/crypto-java/des-cipher/safe/A.java` — and a classifier that never
 * matches makes every "did not fire on the safe twin" assertion vacuous.
 */
function classify(path: string): { rule: string; kind: string } {
  const parts = path.split(/[\\/]/);
  const at = parts.indexOf('fixtures');
  return at < 0 ? { rule: '', kind: '' } : { rule: parts[at + 2] ?? '', kind: parts[at + 3] ?? '' };
}

/** Opengrep over one path, with a config it was given. Findings only. */
function scan(config: string, target: string): Finding[] {
  const run = spawnSync('opengrep', ['scan', '--config', config, '--json', '--quiet', '--disable-version-check', target], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.status !== 0 && run.status !== 1) throw new Error(`opengrep exited ${run.status}: ${run.stderr}`);
  const parsed = JSON.parse(run.stdout) as { results?: Array<{ check_id: string; path: string }> };
  return (parsed.results ?? []).map((result) => ({ check_id: result.check_id, path: result.path }));
}

describe('the rule packs this repository ships', () => {
  it('every pack declares the id and version a result has to be able to cite', () => {
    const found = packs();
    expect(found.length).toBeGreaterThan(0);
    for (const pack of found) {
      expect(pack.packId, `${pack.stem} has no '# pack:' header`).not.toBe('');
      expect(pack.version, `${pack.stem} has no '# version:' header`).toMatch(/^\d+\.\d+\.\d+$/);
      expect(pack.rules.length, `${pack.stem} declares no rules`).toBeGreaterThan(0);
    }
  });

  it('a rule id is unique inside its pack, because the fixture directory is its last segment', () => {
    for (const pack of packs()) {
      const seen = new Map<string, string>();
      for (const rule of pack.rules) {
        const name = suffix(rule.id);
        expect(seen.has(name), `${pack.stem} has two rules called '${name}'`).toBe(false);
        seen.set(name, rule.id);
      }
    }
  });

  it('every rule carries a vulnerable fixture, a safe twin and a negative, each holding a file', () => {
    const missing: string[] = [];
    for (const pack of packs()) {
      for (const rule of pack.rules) {
        for (const kind of ['vulnerable', 'safe', 'negative']) {
          const directory = join(FIXTURES, pack.stem, suffix(rule.id), kind);
          // A directory is not a fixture: an empty negative is invisible to every
          // assertion below, and silent absence is the thing this file exists for.
          if (filesIn(directory).length === 0) missing.push(`${pack.stem}/${suffix(rule.id)}/${kind}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });

  it('the pack a suite descriptor names is the version the file declares', () => {
    const descriptor = JSON.parse(readFileSync(join(REPO, 'benchmark', 'suites', 'owasp-java.json'), 'utf8')) as {
      configurations: Array<{ rules: { extra?: Array<{ id: string; version: string; path: string }> } }>;
    };
    const cited = descriptor.configurations.flatMap((configuration) => configuration.rules.extra ?? []);
    expect(cited.length).toBeGreaterThan(0);
    for (const pack of cited) {
      const text = readFileSync(join(REPO, pack.path), 'utf8');
      expect(/^\s*#\s*pack:\s*(\S+)\s*$/m.exec(text)?.[1]).toBe(pack.id);
      expect(/^\s*#\s*version:\s*(\S+)\s*$/m.exec(text)?.[1]).toBe(pack.version);
    }
  });
});

describe('a committed pack a suite cites', () => {
  const rules = (extra: Array<{ id: string; version: string; path: string }>) =>
    materialiseRules({
      id: 'wiring-test',
      rules: { kind: 'directory', path: join(RULES, 'fixtures'), extra },
      cache: mkdtempSync(join(tmpdir(), 'arniko-pack-')),
    });

  it('reads the id and version a pack declares', () => {
    expect(readPackHeader(join(RULES, 'crypto-java.yml'))).toEqual({ id: 'arniko-crypto-java', version: '1.0.0' });
  });

  it('folds the pack into the digest a result cites, so a changed rule changes the number', async () => {
    const pack = { id: 'arniko-crypto-java', version: '1.0.0', path: 'benchmark/rules/crypto-java.yml' };
    const withPack = await rules([pack]);
    const without = await rules([]);
    expect(withPack.digest).not.toBe(without.digest);
    expect(withPack.source).toContain('pack:arniko-crypto-java@1.0.0');
    expect(withPack.packs[0]?.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(withPack.roots.some((root) => root.endsWith('crypto-java.yml'))).toBe(true);
  });

  it('refuses a pack whose file declares a different version than the descriptor cites', async () => {
    await expect(rules([{ id: 'arniko-crypto-java', version: '9.9.9', path: 'benchmark/rules/crypto-java.yml' }])).rejects.toThrow(
      /declares 'arniko-crypto-java 1\.0\.0' but the suite descriptor names 'arniko-crypto-java 9\.9\.9'/,
    );
  });

  it('refuses a pack path that is not in this checkout', async () => {
    await expect(rules([{ id: 'arniko-gone', version: '1.0.0', path: 'benchmark/rules/gone.yml' }])).rejects.toThrow(
      /not in this checkout/,
    );
  });
});

describe('a suite descriptor, before it costs a scan', () => {
  const descriptor = () =>
    JSON.parse(readFileSync(join(REPO, 'benchmark', 'suites', 'owasp-java.json'), 'utf8')) as Record<string, unknown>;

  /** The one configuration that runs a pack committed here, so a test can break it. */
  const extraOf = (value: Record<string, unknown>): { extra: Array<{ version: string; path: string }> } => {
    const configurations = value['configurations'] as Array<{ rules: { extra?: unknown } }>;
    const found = configurations.find((configuration) => Array.isArray(configuration.rules.extra));
    if (!found) throw new Error('the descriptor names no pack committed in this repository');
    return found.rules as { extra: Array<{ version: string; path: string }> };
  };

  it('accepts the committed descriptor', () => {
    expect(readSuite(descriptor(), 'owasp-java').problems).toEqual([]);
  });

  it('accepts both matching modes it now implements', () => {
    for (const mode of ['first', 'any']) {
      const good = descriptor();
      good['matching'] = { rule: 'owasp-cwe', cweTagMode: mode };
      expect(readSuite(good, 'owasp-java').problems, mode).toEqual([]);
    }
  });

  it('refuses a matching mode the scorer does not implement', () => {
    const bad = descriptor();
    bad['matching'] = { rule: 'owasp-cwe', cweTagMode: 'all-of-them' };
    expect(readSuite(bad, 'owasp-java').problems.join(' ')).toMatch(/must be 'any' or 'first'/);
  });

  it('refuses a pack path that leaves the repository', () => {
    const bad = descriptor();
    extraOf(bad).extra[0]!.path = '../outside/crypto.yml';
    expect(readSuite(bad, 'owasp-java').problems.join(' ')).toMatch(/inside this repository/);
  });

  it('refuses a pack with no version to cite', () => {
    const bad = descriptor();
    extraOf(bad).extra[0]!.version = 'latest';
    expect(readSuite(bad, 'owasp-java').problems.join(' ')).toMatch(/semantic version/);
  });
});

describe.skipIf(!HAS_OPENGREP)('every rule against its own fixtures', () => {
  const found = packs();

  it('fires on the vulnerable file and never on the safe twin or the negative', () => {
    const failures: string[] = [];
    for (const pack of found) {
      const results = scan(pack.file, join(FIXTURES, pack.stem));
      // Opengrep prefixes a rule's id with the config path it read, so the id a
      // finding carries ends with the id written in the pack.
      // Where each rule fired, keyed by the rule the finding names and the
      // fixture directory it landed in. Both come from the path, not from a guess.
      const fired = new Map<string, Set<string>>();
      for (const result of results) {
        const { rule: directory, kind } = classify(result.path);
        if (kind === '') failures.push(`${pack.stem}: a finding landed outside a fixture directory (${result.path})`);
        const owner = pack.rules.find((rule) => result.check_id === rule.id || result.check_id.endsWith(`.${rule.id}`));
        if (!owner) failures.push(`${pack.stem}: a finding carries a rule this pack does not declare (${result.check_id})`);
        if (owner && directory !== suffix(owner.id)) {
          failures.push(`${pack.stem}/${suffix(owner.id)}: fired inside ${directory}/, which is another rule's fixture`);
        }
        const name = suffix(owner?.id ?? result.check_id);
        if (!fired.has(name)) fired.set(name, new Set());
        fired.get(name)?.add(kind);
      }
      for (const rule of pack.rules) {
        const name = suffix(rule.id);
        const kinds = fired.get(name) ?? new Set<string>();
        if (!kinds.has('vulnerable')) failures.push(`${pack.stem}/${name}: no finding on its vulnerable fixture`);
        if (kinds.has('safe')) failures.push(`${pack.stem}/${name}: fired on its safe twin`);
        if (kinds.has('negative')) failures.push(`${pack.stem}/${name}: fired on its negative fixture`);
        for (const kind of kinds) {
          if (!['vulnerable', 'safe', 'negative'].includes(kind)) failures.push(`${pack.stem}/${name}: fired under an unexpected directory '${kind}'`);
        }
      }
    }
    expect(failures).toEqual([]);
  });

  it('no pack fires on another pack\'s safe twin or negative', () => {
    const failures: string[] = [];
    for (const pack of found) {
      for (const result of scan(pack.file, FIXTURES)) {
        const kind = /[\\/](safe|negative)[\\/]/.exec(result.path)?.[1];
        if (kind) failures.push(`${result.check_id} fired on a ${kind} fixture: ${result.path.slice(result.path.indexOf('fixtures'))}`);
      }
    }
    expect(failures).toEqual([]);
  });

  it('the SQL rule separates a call boundary from a table lookup (SAL-102)', () => {
    const pack = found.find((entry) => entry.stem === 'injection');
    expect(pack).toBeDefined();
    const results = scan(pack?.file ?? '', join(FIXTURES, 'injection', 'sql-injection-python'));
    const fired = results.filter((result) => result.check_id.endsWith('sql-injection-python'));
    expect(fired.some((result) => result.path.includes('vulnerable'))).toBe(true);
    expect(fired.some((result) => result.path.includes('negative'))).toBe(false);
    expect(fired.some((result) => result.path.includes('safe'))).toBe(false);
  });
});

/**
 * `--rules` names packs, and a blank entry is not one.
 *
 * The parser resolved each entry before dropping the empties, and `resolve('')`
 * is the working directory. A trailing comma therefore added the repository root
 * as a third `--config`, and the run wrote a file whose configuration named four
 * packs and three paths. Splitting is a pure function so it can be held to that.
 */
describe('the rule roots a --rules argument names', () => {
  it('drops a blank entry instead of resolving it to the working directory', () => {
    const roots = parseRuleRoots('rules/first-party,rules/python-web,');

    expect(roots).toHaveLength(2);
    expect(roots.every((root) => root !== process.cwd())).toBe(true);
    expect(roots.map((root) => root.split('/').pop())).toEqual(['first-party', 'python-web']);
  });

  it('trims and resolves each remaining root, and keeps a comma-free path intact', () => {
    expect(parseRuleRoots(' rules/first-party , rules/python-web ')).toEqual([
      resolve('rules/first-party'),
      resolve('rules/python-web'),
    ]);
    expect(parseRuleRoots('/tmp/one-pack')).toEqual(['/tmp/one-pack']);
  });

  it('returns nothing for an argument that names no root at all', () => {
    expect(parseRuleRoots(',, ,')).toEqual([]);
  });
});
